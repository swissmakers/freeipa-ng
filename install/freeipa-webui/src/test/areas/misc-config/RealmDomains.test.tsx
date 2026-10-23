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
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import RealmDomains from "src/pages/RealmDomains/RealmDomains";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const rights = { associateddomain: "rscwo", objectclass: "rscwo" };

const realmServer = (
  domains: string[],
  mod: (args: unknown[], options: Record<string, unknown>) => unknown = (
    _args,
    options
  ) => {
    domains = options.associateddomain as string[];
    return showOutput({ associateddomain: domains });
  }
) =>
  mockIpaServer({
    handlers: {
      realmdomains_show: () =>
        showOutput({
          associateddomain: domains,
          attributelevelrights: rights,
        }),
      realmdomains_mod: mod,
    },
  });

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

const renderPage = () =>
  renderWithProviders(<RealmDomains />, {
    route: "/realm-domains",
    metadata: adminMetadata(),
  });

describe("RealmDomains", { timeout: 30000 }, () => {
  it("lists the realm domains with the IPA domain locked", async () => {
    server = realmServer(["ipa.test", "example.org"]);
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Realm domains" })
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 2")).toHaveValue("example.org")
    );
    expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test");
    expect(server.callsOf("realmdomains_show")[0].options).toMatchObject({
      all: true,
      rights: true,
    });
    // the IPA server domain cannot be removed
    expect(
      screen.getByRole("button", { name: "Remove domain ipa.test" })
    ).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Remove domain example.org" })
    ).toBeEnabled();
    expect(byCy("realm-domains-button-save")).toBeDisabled();
  });

  it("adds a domain and saves it with the DNS check", async () => {
    server = realmServer(["ipa.test"]);
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test")
    );

    fireEvent.click(screen.getByRole("button", { name: "Add domain" }));
    fireEvent.change(screen.getByLabelText("Domain 2"), {
      target: { value: "new.example" },
    });
    fireEvent.click(byCy("realm-domains-button-save"));
    expect(
      await screen.findByText("Do you also want to perform DNS check?")
    ).toBeInTheDocument();
    fireEvent.click(byCy("modal-button-check-dns"));

    await waitFor(() =>
      expect(server!.callsOf("realmdomains_mod")).toHaveLength(1)
    );
    const options = server.callsOf("realmdomains_mod")[0].options;
    expect(options.associateddomain).toEqual(["ipa.test", "new.example"]);
    expect(options.force).toBeUndefined();
    expect(
      await screen.findByText("Realm domains updated")
    ).toBeInTheDocument();
  });

  it("forces the update without DNS check", async () => {
    server = realmServer(["ipa.test", "old.example"]);
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 2")).toHaveValue("old.example")
    );

    fireEvent.click(
      screen.getByRole("button", { name: "Remove domain old.example" })
    );
    fireEvent.click(byCy("realm-domains-button-save"));
    fireEvent.click(await waitFor(() => byCy("modal-button-force-update")));

    await waitFor(() =>
      expect(server!.callsOf("realmdomains_mod")).toHaveLength(1)
    );
    expect(server.callsOf("realmdomains_mod")[0].options).toMatchObject({
      associateddomain: ["ipa.test"],
      force: true,
    });
  });

  it("does not save invalid or duplicate domains", async () => {
    server = realmServer(["ipa.test"]);
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test")
    );
    fireEvent.click(screen.getByRole("button", { name: "Add domain" }));
    fireEvent.change(screen.getByLabelText("Domain 2"), {
      target: { value: "not a domain" },
    });
    expect(
      screen.getByText("Enter a valid domain name that is not listed twice.")
    ).toBeInTheDocument();
    expect(byCy("realm-domains-button-save")).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Domain 2"), {
      target: { value: "IPA.test" },
    });
    expect(byCy("realm-domains-button-save")).toBeDisabled();
  });

  it("reverts local changes", async () => {
    server = realmServer(["ipa.test"]);
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test")
    );
    fireEvent.click(screen.getByRole("button", { name: "Add domain" }));
    expect(byCy("realm-domains-button-revert")).toBeEnabled();
    fireEvent.click(byCy("realm-domains-button-revert"));
    expect(screen.queryByLabelText("Domain 2")).not.toBeInTheDocument();
    expect(byCy("realm-domains-button-revert")).toBeDisabled();
  });

  it("shows server errors and warnings", async () => {
    server = realmServer(["ipa.test"], () =>
      rpcError(
        3009,
        "ValidationError",
        "invalid 'domain': DNS zone for each realmdomain must contain SOA or NS records. No records found for: new.example"
      )
    );
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test")
    );
    fireEvent.click(screen.getByRole("button", { name: "Add domain" }));
    fireEvent.change(screen.getByLabelText("Domain 2"), {
      target: { value: "new.example" },
    });
    fireEvent.click(byCy("realm-domains-button-save"));
    fireEvent.click(await waitFor(() => byCy("modal-button-check-dns")));
    expect(
      await screen.findByText(/No records found for: new.example/)
    ).toBeInTheDocument();
    // the local list is kept for a forced retry
    expect(screen.getByLabelText("Domain 2")).toHaveValue("new.example");
  });

  it("is read-only without write rights", async () => {
    server = mockIpaServer({
      handlers: {
        realmdomains_show: () =>
          showOutput({
            associateddomain: ["ipa.test"],
            attributelevelrights: { associateddomain: "rsc" },
          }),
      },
    });
    renderPage();
    await waitFor(() =>
      expect(screen.getByLabelText("Domain 1")).toHaveValue("ipa.test")
    );
    expect(
      screen.queryByRole("button", { name: "Add domain" })
    ).not.toBeInTheDocument();
  });

  it("shows a load error with retry", async () => {
    server = mockIpaServer({
      handlers: {
        realmdomains_show: () =>
          rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    renderPage();
    expect(
      await screen.findByText("Cannot load the realm domains")
    ).toBeInTheDocument();
    expect(screen.getByText("Insufficient access")).toBeInTheDocument();
  });
});
