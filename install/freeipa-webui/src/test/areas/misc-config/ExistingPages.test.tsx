/**
 * misc-config additions to existing pages: managed permission attributes,
 * DNS forward zone permission actions, automember default group removal,
 * configuration and user fields, passkey authentication type.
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
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import PermissionsSettings from "src/pages/Permissions/PermissionsSettings";
import DnsForwardZoneActionsKebab from "src/components/MiscConfig/DnsForwardZoneActionsKebab";
import useAutomemberDefaultGroup from "src/components/MiscConfig/useAutomemberDefaultGroup";
import ConfigHostOptions from "src/pages/Configuration/ConfigHostOptions";
import ConfigServiceOptions from "src/pages/Configuration/ConfigServiceOptions";
import UsersIdentity from "src/components/UsersSections/UsersIdentity";
import UsersContactSettings from "src/components/UsersSections/UsersContactSettings";
import UsersMiscInfo from "src/components/UsersSections/UsersMiscInfo";
import { apiToPermission } from "src/utils/permissionsUtils";
import type {
  Metadata,
  Permission,
  User,
} from "src/utils/datatypes/globalDataTypes";
import { testMetadata } from "./fixtures";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

const findCy = (value: string) =>
  waitFor(() => {
    const element = byCy(value);
    if (!element) throw new Error(`no [data-cy='${value}']`);
    return element;
  });

// ------------------------------------------------------------ permissions

const permissionMetadata = (): Metadata =>
  ({
    objects: {
      permission: {
        name: "permission",
        takes_params: [
          { name: "cn", flags: [] },
          { name: "ipapermbindruletype", flags: [] },
          {
            name: "ipapermright",
            flags: [],
            values: [
              "read",
              "search",
              "compare",
              "write",
              "add",
              "delete",
              "all",
            ],
          },
          { name: "type", flags: [] },
          { name: "ipapermlocation", flags: [] },
          { name: "extratargetfilter", flags: [] },
          { name: "ipapermtarget", flags: [] },
          { name: "memberof", flags: [] },
          { name: "attrs", flags: [] },
        ],
      },
    },
  }) as unknown as Metadata;

/** permission_show --all --rights of a managed permission on webui1. */
const managedPermission = (): Partial<Permission> =>
  apiToPermission({
    cn: ["System: Read Service Delegations"],
    ipapermissiontype: ["SYSTEM", "V2", "MANAGED"],
    ipapermbindruletype: ["permission"],
    ipapermlocation: ["cn=s4u2proxy,cn=etc,dc=ipa,dc=test"],
    ipapermdefaultattr: [
      "ipaallowedtarget",
      "cn",
      "memberprincipal",
      "objectclass",
    ],
    ipapermincludedattr: ["description"],
    ipapermright: ["read", "search", "compare"],
    attrs: [
      "cn",
      "description",
      "ipaallowedtarget",
      "memberprincipal",
      "objectclass",
    ],
    member_privilege: ["Service Administrators"],
    attributelevelrights: {
      cn: "rscwo",
      ipapermright: "rscwo",
      ipapermbindruletype: "rscwo",
      ipapermlocation: "rscwo",
      attrs: "rscwo",
      objectclass: "rscwo",
    },
  });

const renderPermission = (permission: Partial<Permission>) =>
  renderWithProviders(
    <PermissionsSettings
      permission={permission}
      originalPermission={permission}
      metadata={permissionMetadata()}
      onPermissionChange={() => {}}
      onRefresh={() => {}}
      isModified={false}
      modifiedValues={() => ({})}
      onResetValues={() => {}}
    />,
    { metadata: adminMetadata() }
  );

describe("Permission settings (managed attributes)", { timeout: 30000 }, () => {
  it("maps the real attribute names (bug: *multivalued)", () => {
    const permission = managedPermission();
    expect(permission.ipapermdefaultattr).toHaveLength(4);
    expect(permission.ipapermincludedattr).toEqual(["description"]);
    expect(permission.ipapermexcludedattr).toEqual([]);
    expect(permission).not.toHaveProperty("ipapermincludedattrmultivalued");
  });

  it("shows the attribute breakdown and locks managed fields", async () => {
    server = mockIpaServer({ handlers: { group_find: () => findOutput([]) } });
    renderPermission(managedPermission());

    expect(
      await screen.findByRole("heading", { name: "Attribute breakdown" })
    ).toBeInTheDocument();
    const defaults = byCy(
      "permissions-tab-settings-managed-ipapermdefaultattr"
    );
    expect(within(defaults).getByText("memberprincipal")).toBeInTheDocument();
    expect(
      within(
        byCy("permissions-tab-settings-managed-ipapermincludedattr")
      ).getByText("description")
    ).toBeInTheDocument();
    expect(
      within(
        byCy("permissions-tab-settings-managed-ipapermexcludedattr")
      ).getByText("None")
    ).toBeInTheDocument();
    expect(byCy("permissions-tab-settings-managed-notice")).toHaveTextContent(
      "Managed permission"
    );
    // granted rights are fixed on managed permissions
    for (const right of ["read", "write", "all"]) {
      expect(
        byCy("permissions-tab-settings-checkbox-ipapermright-" + right)
      ).toBeDisabled();
    }
    // subtree is read-only, the name stays editable
    expect(
      byCy("permissions-tab-settings-textbox-ipapermlocation")
    ).toHaveAttribute("readonly");
    expect(byCy("permissions-tab-settings-textbox-cn")).not.toHaveAttribute(
      "readonly"
    );
  });

  it("has no breakdown for normal permissions", async () => {
    server = mockIpaServer({ handlers: { group_find: () => findOutput([]) } });
    renderPermission(
      apiToPermission({
        cn: ["custom"],
        ipapermissiontype: ["V2"],
        ipapermright: ["read"],
        attributelevelrights: { objectclass: "rscwo", ipapermright: "rscwo" },
      })
    );
    await screen.findByRole("heading", { name: "Target" });
    expect(
      screen.queryByRole("heading", { name: "Attribute breakdown" })
    ).not.toBeInTheDocument();
    expect(byCy("permissions-tab-settings-managed-notice")).toBeNull();
    for (const right of ["read", "write", "all"]) {
      expect(
        byCy("permissions-tab-settings-checkbox-ipapermright-" + right)
      ).toBeEnabled();
    }
  });
});

// ------------------------------------------------- DNS forward zone permission

const zone = (managedby?: string) => ({
  idnsname: [{ __dns_name__: "fwd.example." }],
  ...(managedby ? { managedby: [managedby] } : {}),
  attributelevelrights: { managedby: "rscwo" },
});

describe("DNS forward zone permission actions", { timeout: 30000 }, () => {
  it("adds the zone permission", async () => {
    let managedBy: string | undefined;
    server = mockIpaServer({
      handlers: {
        dnsforwardzone_show: () => showOutput(zone(managedBy)),
        dnsforwardzone_add_permission: () => {
          managedBy =
            "cn=Manage DNS zone fwd.example.,cn=permissions,cn=pbac,dc=ipa,dc=test";
          return {
            result: true,
            value: "Manage DNS zone fwd.example.",
            summary: 'Added system permission "Manage DNS zone fwd.example."',
          };
        },
      },
    });
    renderWithProviders(
      <DnsForwardZoneActionsKebab idnsname="fwd.example." dataCy="kebab" />,
      { metadata: adminMetadata() }
    );
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_show")).toHaveLength(1)
    );
    expect(server.callsOf("dnsforwardzone_show")[0]).toMatchObject({
      args: ["fwd.example."],
      options: { all: true, rights: true },
    });
    fireEvent.click(byCy("kebab"));
    const add = await findCy("kebab-add-permission");
    await waitFor(() =>
      expect(add.querySelector("button") as HTMLElement).not.toBeDisabled()
    );
    expect(
      byCy("kebab-remove-permission").querySelector("button") as HTMLElement
    ).toBeDisabled();
    fireEvent.click(add.querySelector("button") as HTMLElement);

    expect(
      await screen.findByText(
        "Are you sure you want to add permission for the following DNS forward zone?"
      )
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-ok"));
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_add_permission")).toHaveLength(1)
    );
    expect(server.callsOf("dnsforwardzone_add_permission")[0].args).toEqual([
      "fwd.example.",
    ]);
    expect(
      await screen.findByText(
        'Added system permission "Manage DNS zone fwd.example."'
      )
    ).toBeInTheDocument();
    // status reloaded: now the permission can be removed
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_show")).toHaveLength(2)
    );
  });

  it("offers removal when the zone has a permission", async () => {
    server = mockIpaServer({
      handlers: {
        dnsforwardzone_show: () =>
          showOutput(zone("cn=Manage DNS zone fwd.example.,cn=x")),
        dnsforwardzone_remove_permission: () =>
          rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderWithProviders(
      <DnsForwardZoneActionsKebab idnsname="fwd.example." dataCy="kebab" />,
      { metadata: adminMetadata() }
    );
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_show")).toHaveLength(1)
    );
    fireEvent.click(byCy("kebab"));
    const remove = await findCy("kebab-remove-permission");
    await waitFor(() =>
      expect(remove.querySelector("button") as HTMLElement).not.toBeDisabled()
    );
    fireEvent.click(remove.querySelector("button") as HTMLElement);
    fireEvent.click(await findCy("modal-button-ok"));
    expect(await screen.findByText("Insufficient access")).toBeInTheDocument();
    expect(server.callsOf("dnsforwardzone_remove_permission")[0].args).toEqual([
      "fwd.example.",
    ]);
  });
});

describe("DNS forward zone status actions", { timeout: 30000 }, () => {
  it("disables an enabled zone and reloads the details", async () => {
    let active = true;
    let refreshed = 0;
    server = mockIpaServer({
      handlers: {
        dnsforwardzone_show: () =>
          showOutput({ ...zone(), idnszoneactive: active }),
        dnsforwardzone_disable: () => {
          active = false;
          return {
            result: true,
            value: "fwd.example.",
            summary: 'Disabled DNS forward zone "fwd.example."',
          };
        },
      },
    });
    renderWithProviders(
      <DnsForwardZoneActionsKebab
        idnsname="fwd.example."
        dataCy="kebab"
        onRefresh={() => refreshed++}
      />,
      { metadata: adminMetadata() }
    );
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_show")).toHaveLength(1)
    );
    fireEvent.click(byCy("kebab"));
    const disable = await findCy("kebab-disable");
    await waitFor(() =>
      expect(disable.querySelector("button") as HTMLElement).not.toBeDisabled()
    );
    expect(
      byCy("kebab-enable").querySelector("button") as HTMLElement
    ).toBeDisabled();
    fireEvent.click(disable.querySelector("button") as HTMLElement);
    expect(
      await screen.findByText(
        "Are you sure you want to disable the following DNS forward zone?"
      )
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-ok"));
    expect(
      await screen.findByText('Disabled DNS forward zone "fwd.example."')
    ).toBeInTheDocument();
    expect(server.callsOf("dnsforwardzone_disable")[0].args).toEqual([
      "fwd.example.",
    ]);
    expect(refreshed).toBe(1);
    // status reloaded: now the zone can be enabled again
    await waitFor(() =>
      expect(server!.callsOf("dnsforwardzone_show")).toHaveLength(2)
    );
  });

  it("deletes the zone and reports a refusal", async () => {
    server = mockIpaServer({
      handlers: {
        dnsforwardzone_show: () =>
          showOutput({ ...zone(), idnszoneactive: false }),
        dnsforwardzone_del: () =>
          rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderWithProviders(
      <DnsForwardZoneActionsKebab idnsname="fwd.example." dataCy="kebab" />,
      { metadata: adminMetadata() }
    );
    fireEvent.click(byCy("kebab"));
    fireEvent.click(
      (await findCy("kebab-delete")).querySelector("button") as HTMLElement
    );
    fireEvent.click(await findCy("modal-button-ok"));
    expect(await screen.findByText("Insufficient access")).toBeInTheDocument();
    expect(server.callsOf("dnsforwardzone_del")[0].args).toEqual([
      "fwd.example.",
    ]);
  });
});

// ----------------------------------------------- automember default group

const DefaultGroupHarness = ({ isRemoval }: { isRemoval: boolean }) => {
  const { apply } = useAutomemberDefaultGroup("hostgroup");
  const [result, setResult] = React.useState("");
  return (
    <>
      <button
        type="button"
        onClick={() =>
          apply("webservers", isRemoval).then((ok) => setResult(String(ok)))
        }
      >
        apply
      </button>
      <span data-cy="result">{result}</span>
    </>
  );
};

describe("Automember default group", { timeout: 30000 }, () => {
  it("accepts setting the group that is already the default", async () => {
    server = mockIpaServer({
      handlers: {
        automember_default_group_set: () =>
          rpcError(4202, "EmptyModlist", "no modifications to be performed"),
      },
    });
    renderWithProviders(<DefaultGroupHarness isRemoval={false} />, {
      metadata: adminMetadata(),
    });
    fireEvent.click(screen.getByText("apply"));
    await waitFor(() => expect(byCy("result")).toHaveTextContent("true"));
    expect(
      await screen.findByText("Default group updated")
    ).toBeInTheDocument();
  });

  it("removes the default group with automember_default_group_remove", async () => {
    server = mockIpaServer({
      handlers: {
        automember_default_group_remove: () => ({
          result: { cn: ["Hostgroup"] },
          value: "hostgroup",
          summary:
            'Removed default (fallback) group for automember "hostgroup"',
        }),
      },
    });
    renderWithProviders(<DefaultGroupHarness isRemoval />, {
      metadata: adminMetadata(),
    });
    fireEvent.click(screen.getByText("apply"));
    await waitFor(() => expect(byCy("result")).toHaveTextContent("true"));
    expect(server.callsOf("automember_default_group_remove")[0]).toMatchObject({
      args: [],
      options: { type: "hostgroup" },
    });
    expect(
      await screen.findByText("Default group removed")
    ).toBeInTheDocument();
  });

  it("sets a default group and reports server errors", async () => {
    server = mockIpaServer({
      handlers: {
        automember_default_group_set: () =>
          rpcError(4001, "NotFound", "webservers: host group not found"),
      },
    });
    renderWithProviders(<DefaultGroupHarness isRemoval={false} />, {
      metadata: adminMetadata(),
    });
    fireEvent.click(screen.getByText("apply"));
    await waitFor(() => expect(byCy("result")).toHaveTextContent("false"));
    expect(
      server.callsOf("automember_default_group_set")[0].options
    ).toMatchObject({
      type: "hostgroup",
      automemberdefaultgroup: "webservers",
    });
    expect(
      await screen.findByText("webservers: host group not found")
    ).toBeInTheDocument();
  });
});

// ------------------------------------------------- configuration and users

describe("Configuration and user fields", () => {
  it("edits the maximum hostname length and the service key type", () => {
    let config: Record<string, unknown> = {
      ipamaxhostnamelength: "64",
      ipaservicekeytypesize: "rsa:2048",
      ipakrbauthzdata: ["MS-PAC"],
      attributelevelrights: {
        ipamaxhostnamelength: "rscwo",
        ipaservicekeytypesize: "rscwo",
        ipakrbauthzdata: "rscwo",
      },
    };
    const onChange = (value: Record<string, unknown>) => {
      config = value;
    };
    renderWithProviders(
      <>
        <ConfigHostOptions
          ipaObject={config}
          recordOnChange={onChange}
          metadata={testMetadata()}
        />
        <ConfigServiceOptions
          ipaObject={config}
          recordOnChange={onChange}
          metadata={testMetadata()}
        />
      </>
    );
    expect(screen.getByText("Maximum hostname length")).toBeInTheDocument();
    const keyType = screen.getByLabelText("Service key type and size");
    expect(keyType).toHaveValue("rsa:2048");
    fireEvent.change(keyType, { target: { value: "rsa:3072" } });
    expect(config.ipaservicekeytypesize).toBe("rsa:3072");
  });

  it("shows display name, initials, fax and car license", () => {
    const user = {
      uid: "jdoe",
      displayname: "Johnny",
      initials: "JD",
      facsimiletelephonenumber: ["+41 44 000 00 00"],
      carlicense: ["ZH 123"],
      attributelevelrights: { objectclass: "rscwo" },
    } as unknown as Partial<User>;
    renderWithProviders(
      <>
        <UsersIdentity
          user={user}
          onUserChange={() => {}}
          metadata={testMetadata()}
        />
        <UsersContactSettings
          user={user}
          onUserChange={() => {}}
          metadata={testMetadata()}
        />
        <UsersMiscInfo
          user={user}
          onUserChange={() => {}}
          metadata={testMetadata()}
        />
      </>
    );
    expect(screen.getByLabelText("Display name")).toHaveValue("Johnny");
    expect(screen.getByLabelText("Initials")).toHaveValue("JD");
    expect(screen.getByText("Fax number")).toBeInTheDocument();
    expect(screen.getByDisplayValue("+41 44 000 00 00")).toBeInTheDocument();
    expect(screen.getByText("Car license")).toBeInTheDocument();
    expect(screen.getByDisplayValue("ZH 123")).toBeInTheDocument();
  });
});
