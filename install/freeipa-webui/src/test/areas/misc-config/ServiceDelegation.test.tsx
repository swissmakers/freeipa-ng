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
import ServiceDelegationList from "src/pages/ServiceDelegation/ServiceDelegationList";
import ServiceDelegationDetails from "src/pages/ServiceDelegation/ServiceDelegationDetails";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

/** Wait until an element with this data-cy exists. */
const findCy = (value: string) =>
  waitFor(() => {
    const element = byCy(value);
    if (!element) throw new Error(`no [data-cy='${value}']`);
    return element;
  });

const HTTP = "HTTP/webui1.ipa.test@IPA.TEST";

const rules = () => [
  {
    cn: ["ipa-http-delegation"],
    memberprincipal: [HTTP],
    ipaallowedtarget_servicedelegationtarget: [
      "ipa-ldap-delegation-targets",
      "ipa-cifs-delegation-targets",
    ],
  },
  {
    cn: ["web-to-db"],
    memberprincipal: [],
    ipaallowedtarget_servicedelegationtarget: [],
  },
];

describe("ServiceDelegationList", { timeout: 30000 }, () => {
  it("lists the rules with all entries and their targets", async () => {
    server = mockIpaServer({
      handlers: { servicedelegationrule_find: () => findOutput(rules()) },
    });
    renderWithProviders(<ServiceDelegationList kind="rule" />, {
      route: "/service-delegation-rules",
      metadata: adminMetadata(),
    });
    expect(await screen.findByText("web-to-db")).toBeInTheDocument();
    const call = server.callsOf("servicedelegationrule_find")[0];
    expect(call.args).toEqual([""]);
    expect(call.options).toMatchObject({ sizelimit: 0, no_members: false });

    const protectedRow = document.getElementById("ipa-http-delegation")!;
    expect(within(protectedRow).getByText("Protected")).toBeInTheDocument();
    expect(within(protectedRow).getByRole("checkbox")).toBeDisabled();
    expect(
      within(protectedRow).getByText(
        "ipa-ldap-delegation-targets, ipa-cifs-delegation-targets"
      )
    ).toBeInTheDocument();
    expect(within(protectedRow).getByText(HTTP)).toBeInTheDocument();
  });

  it("searches on the server", async () => {
    server = mockIpaServer({
      handlers: {
        servicedelegationtarget_find: ([criteria]) =>
          findOutput(
            criteria === "ldap"
              ? [{ cn: ["ipa-ldap-delegation-targets"] }]
              : [{ cn: ["t1"] }]
          ),
      },
    });
    renderWithProviders(<ServiceDelegationList kind="target" />, {
      route: "/service-delegation-targets?search=ldap",
      metadata: adminMetadata(),
    });
    expect(
      await screen.findByText("ipa-ldap-delegation-targets")
    ).toBeInTheDocument();
    expect(server.callsOf("servicedelegationtarget_find")[0].args).toEqual([
      "ldap",
    ]);
    // targets have no target column
    expect(screen.queryByText("Delegation targets")).not.toBeInTheDocument();
  });

  it("adds a rule", async () => {
    const entries = rules();
    server = mockIpaServer({
      handlers: {
        servicedelegationrule_find: () => findOutput(entries),
        servicedelegationrule_add: ([cn]) => {
          entries.push({
            cn: [cn as string],
            memberprincipal: [],
            ipaallowedtarget_servicedelegationtarget: [],
          });
          return showOutput({ cn: [cn] }, cn as string);
        },
      },
    });
    renderWithProviders(<ServiceDelegationList kind="rule" />, {
      route: "/service-delegation-rules",
      metadata: adminMetadata(),
    });
    await screen.findByText("web-to-db");
    fireEvent.click(byCy("service-delegation-rules-button-add"));
    const input = await screen.findByLabelText(/Delegation name/);
    fireEvent.change(input, { target: { value: "bad name!" } });
    expect(byCy("modal-button-add")).toBeDisabled();
    fireEvent.change(input, { target: { value: "new rule" } });
    fireEvent.click(byCy("modal-button-add"));

    await waitFor(() =>
      expect(server!.callsOf("servicedelegationrule_add")).toHaveLength(1)
    );
    expect(server.callsOf("servicedelegationrule_add")[0].args).toEqual([
      "new rule",
    ]);
    expect(
      await screen.findByText("Service delegation rule new rule added")
    ).toBeInTheDocument();
    expect(await screen.findByText("new rule")).toBeInTheDocument();
  });

  it("deletes the selected rules in one batch and reports errors", async () => {
    server = mockIpaServer({
      handlers: {
        servicedelegationrule_find: () =>
          findOutput([...rules(), { cn: ["other"] }]),
        servicedelegationrule_del: ([cn]) =>
          cn === "other"
            ? rpcError(
                4001,
                "NotFound",
                "other: service delegation rule not found"
              )
            : { result: { failed: [] }, value: [cn], summary: "Deleted" },
      },
    });
    renderWithProviders(<ServiceDelegationList kind="rule" />, {
      route: "/service-delegation-rules",
      metadata: adminMetadata(),
    });
    await screen.findByText("web-to-db");
    fireEvent.click(
      within(document.getElementById("web-to-db")!).getByRole("checkbox")
    );
    fireEvent.click(
      within(document.getElementById("other")!).getByRole("checkbox")
    );
    fireEvent.click(byCy("service-delegation-rules-button-delete"));
    expect(
      await screen.findByText(
        "The following service delegation rules will be deleted:"
      )
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-delete"));

    await waitFor(() =>
      expect(server!.callsOf("servicedelegationrule_del")).toHaveLength(2)
    );
    expect(server.callsOf("servicedelegationrule_del")[0].inBatch).toBe(true);
    expect(
      await screen.findByText("1 service delegation rule deleted")
    ).toBeInTheDocument();
    expect(
      await screen.findByText("other: service delegation rule not found")
    ).toBeInTheDocument();
  });
});

const detailsServer = (
  entry: Record<string, unknown>,
  handlers: Record<
    string,
    (args: unknown[], options: Record<string, unknown>) => unknown
  > = {}
) =>
  mockIpaServer({
    handlers: {
      servicedelegationrule_show: () =>
        showOutput({
          ...entry,
          attributelevelrights: {
            memberprincipal: "rscwo",
            ipaallowedtarget: "rscwo",
          },
        }),
      service_find: () =>
        findOutput([
          { krbcanonicalname: [HTTP], krbprincipalname: [HTTP] },
          {
            krbcanonicalname: ["ldap/webui1.ipa.test@IPA.TEST"],
            krbprincipalname: ["ldap/webui1.ipa.test@IPA.TEST"],
          },
        ]),
      host_find: () => findOutput([{ fqdn: ["client.ipa.test"] }]),
      servicedelegationtarget_find: () =>
        findOutput([{ cn: ["t1"] }, { cn: ["t2"] }]),
      ...handlers,
    },
  });

const renderDetails = (kind: "rule" | "target", cn: string) =>
  renderWithProviders(<ServiceDelegationDetails kind={kind} />, {
    route: `/service-delegation-${kind}s/${encodeURIComponent(cn)}`,
    path: `/service-delegation-${kind}s/:cn`,
    metadata: adminMetadata(),
  });

describe("ServiceDelegationDetails", { timeout: 30000 }, () => {
  it("shows the members and targets of a rule", async () => {
    server = detailsServer({
      cn: ["web-to-db"],
      memberprincipal: [HTTP],
      ipaallowedtarget_servicedelegationtarget: ["t1"],
    });
    renderDetails("rule", "web-to-db");
    const members = await waitFor(() => {
      const table = byCy("service-delegation-rules-members-table");
      expect(table).toBeInTheDocument();
      return table;
    });
    await waitFor(() => expect(within(members).getByText(HTTP)).toBeTruthy());
    const targets = byCy("service-delegation-rules-targets-table");
    expect(within(targets).getByText("t1")).toBeInTheDocument();
    expect(server.callsOf("servicedelegationrule_show")[0]).toMatchObject({
      args: ["web-to-db"],
      options: { all: true, rights: true },
    });
  });

  it("adds member principals from the search and free text", async () => {
    server = detailsServer(
      { cn: ["web-to-db"], memberprincipal: [HTTP] },
      {
        servicedelegationrule_add_member: (_args, options) => ({
          completed: (options.principal as string[]).length,
          failed: { failed_memberprincipal: { memberprincipal: [] } },
          result: { cn: ["web-to-db"] },
        }),
      }
    );
    renderDetails("rule", "web-to-db");
    fireEvent.click(
      await findCy("service-delegation-rules-members-button-add")
    );
    // the current member is not offered, hosts are offered as host/ principals
    const modal = await findCy("add-principals-modal");
    expect(
      await within(modal).findByText("host/client.ipa.test@IPA.TEST")
    ).toBeInTheDocument();
    expect(within(modal).queryByText(HTTP)).not.toBeInTheDocument();
    expect(server.callsOf("service_find")[0].options).toMatchObject({
      pkey_only: true,
      sizelimit: 100,
    });

    fireEvent.click(
      within(modal).getByRole("checkbox", {
        name: "Select ldap/webui1.ipa.test@IPA.TEST",
      })
    );
    fireEvent.change(within(modal).getByLabelText("Other principal"), {
      target: { value: "nfs/files.ipa.test" },
    });
    expect(byCy("modal-button-add")).toHaveTextContent("Add 2");
    fireEvent.click(byCy("modal-button-add"));

    await waitFor(() =>
      expect(server!.callsOf("servicedelegationrule_add_member")).toHaveLength(
        1
      )
    );
    expect(server.callsOf("servicedelegationrule_add_member")[0]).toMatchObject(
      {
        args: ["web-to-db"],
        options: {
          principal: ["ldap/webui1.ipa.test@IPA.TEST", "nfs/files.ipa.test"],
        },
      }
    );
    expect(await screen.findByText("2 principals added")).toBeInTheDocument();
  });

  it("keeps the dialog open when no principal could be added", async () => {
    server = detailsServer(
      { cn: ["t9"] },
      {
        servicedelegationtarget_show: () =>
          showOutput({
            cn: ["t9"],
            attributelevelrights: { memberprincipal: "rscwo" },
          }),
        servicedelegationtarget_add_member: () => ({
          completed: 0,
          failed: {
            failed_memberprincipal: {
              memberprincipal: [["nope/x@IPA.TEST", "no matching entry found"]],
            },
          },
          result: { cn: ["t9"] },
        }),
      }
    );
    renderDetails("target", "t9");
    fireEvent.click(
      await findCy("service-delegation-targets-members-button-add")
    );
    const modal = await findCy("add-principals-modal");
    fireEvent.change(within(modal).getByLabelText("Other principal"), {
      target: { value: "nope/x@IPA.TEST" },
    });
    fireEvent.click(byCy("modal-button-add"));
    expect(
      await within(modal).findByText("nope/x@IPA.TEST: no matching entry found")
    ).toBeInTheDocument();
    // targets have no target section
    expect(
      byCy("service-delegation-targets-targets-table")
    ).not.toBeInTheDocument();
  });

  it("adds and removes delegation targets of a rule", async () => {
    server = detailsServer(
      {
        cn: ["web-to-db"],
        ipaallowedtarget_servicedelegationtarget: ["t1"],
      },
      {
        servicedelegationrule_add_target: () => ({
          completed: 1,
          failed: { ipaallowedtarget: { servicedelegationtarget: [] } },
          result: { cn: ["web-to-db"] },
        }),
        servicedelegationrule_remove_target: () => ({
          completed: 1,
          failed: { ipaallowedtarget: { servicedelegationtarget: [] } },
          result: { cn: ["web-to-db"] },
        }),
      }
    );
    renderDetails("rule", "web-to-db");
    fireEvent.click(
      await findCy("service-delegation-rules-targets-button-add")
    );
    const modal = await findCy("add-targets-modal");
    // t1 is already a target
    fireEvent.click(
      await within(modal).findByRole("checkbox", { name: "Select t2" })
    );
    expect(within(modal).queryByText("t1")).not.toBeInTheDocument();
    fireEvent.click(byCy("modal-button-add"));
    await waitFor(() =>
      expect(server!.callsOf("servicedelegationrule_add_target")).toHaveLength(
        1
      )
    );
    expect(
      server.callsOf("servicedelegationrule_add_target")[0].options
    ).toMatchObject({ servicedelegationtarget: ["t2"] });

    const targets = byCy("service-delegation-rules-targets-table");
    fireEvent.click(
      within(targets).getByRole("checkbox", { name: "Select t1" })
    );
    fireEvent.click(byCy("service-delegation-rules-targets-button-remove"));
    expect(
      await screen.findByText(
        "Remove the following delegation targets from web-to-db?"
      )
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-remove"));
    await waitFor(() =>
      expect(
        server!.callsOf("servicedelegationrule_remove_target")
      ).toHaveLength(1)
    );
    expect(
      server.callsOf("servicedelegationrule_remove_target")[0].options
    ).toMatchObject({ servicedelegationtarget: ["t1"] });
  });

  it("shows not found for unknown entries", async () => {
    server = mockIpaServer({
      handlers: {
        servicedelegationrule_show: () =>
          rpcError(4001, "NotFound", "x: service delegation rule not found"),
      },
    });
    renderDetails("rule", "x");
    expect(await screen.findByText(/404/)).toBeInTheDocument();
  });

  it("does not offer deleting protected entries", async () => {
    server = detailsServer({
      cn: ["ipa-http-delegation"],
      memberprincipal: [HTTP],
    });
    renderDetails("rule", "ipa-http-delegation");
    await waitFor(() =>
      expect(
        byCy("service-delegation-rules-details-button-delete")
      ).toBeDisabled()
    );
    expect(
      screen.getByText(
        "This entry is used by IPA itself and cannot be deleted."
      )
    ).toBeInTheDocument();
  });
});
