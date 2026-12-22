import React from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import CertificateAuthorities from "src/pages/CertificateAuthorities/CertificateAuthorities";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { resetPreferencesForTests } from "src/preferences/preferences";
import { byCy, caEntry, findByCy } from "./helpers";

let server: MockIpaServer;

beforeEach(() => resetPreferencesForTests());

afterEach(() => {
  cleanup();
  server?.restore();
});

const render = (route = "/certificate-authorities") =>
  renderWithProviders(<CertificateAuthorities />, {
    route,
    metadata: adminMetadata(),
  });

const findHandler = () =>
  findOutput([caEntry("ipa", { description: ["IPA CA"] }), caEntry("sub")]);

const selectRow = async (
  user: ReturnType<typeof userEvent.setup>,
  name: string
) => {
  await user.click(
    await screen.findByRole("checkbox", { name: `Select ${name}` })
  );
};

describe("Certificate authorities list", () => {
  it("lists all CAs (sizelimit 0, no --all) with name, subject and description", async () => {
    server = mockIpaServer({ handlers: { ca_find: findHandler } });
    render();

    expect(await screen.findByRole("link", { name: "sub" })).toHaveAttribute(
      "href",
      "/certificate-authorities/sub"
    );
    expect(byCy("table-row-sub-ipacasubjectdn")).toHaveTextContent(
      "CN=sub,O=IPA.TEST"
    );
    expect(byCy("table-row-ipa-description")).toHaveTextContent("IPA CA");
    for (const header of ["Name", "Subject DN", "Description"]) {
      expect(
        screen.getByRole("columnheader", { name: header })
      ).toBeInTheDocument();
    }

    const call = server.callsOf("ca_find")[0];
    expect(call.args).toEqual([""]);
    expect(call.options.sizelimit).toBe(0);
    expect(call.options.all).toBeUndefined();
  });

  it("does not let the IPA CA be selected", async () => {
    server = mockIpaServer({ handlers: { ca_find: findHandler } });
    render();
    expect(
      await screen.findByRole("checkbox", { name: "Select ipa" })
    ).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Select sub" })).toBeEnabled();
  });

  it("searches with the criteria of the URL and paginates client side", async () => {
    server = mockIpaServer({
      handlers: {
        ca_find: () =>
          findOutput(
            Array.from({ length: 12 }, (_, i) => caEntry(`sub${i + 1}`))
          ),
      },
    });
    render("/certificate-authorities?search=sub&p=2&size=10");
    expect(await screen.findByRole("link", { name: "sub11" })).toBeVisible();
    expect(screen.getByRole("link", { name: "sub12" })).toBeVisible();
    expect(screen.queryByRole("link", { name: "sub1" })).toBeNull();
    expect(server.callsOf("ca_find")[0].args).toEqual(["sub"]);
  });

  it("searches again when the same text is submitted again", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({ handlers: { ca_find: findHandler } });
    render("/certificate-authorities?search=sub");
    await screen.findByRole("link", { name: "sub" });
    expect(server.callsOf("ca_find")).toHaveLength(1);

    const input = within(byCy("search")).getByRole("textbox");
    await user.click(input);
    await user.keyboard("{Enter}");
    await waitFor(() => expect(server.callsOf("ca_find")).toHaveLength(2));
    expect(server.callsOf("ca_find")[1].args).toEqual(["sub"]);

    await user.clear(input);
    await user.type(input, "ipa{Enter}");
    await waitFor(() => expect(server.callsOf("ca_find")).toHaveLength(3));
    expect(server.callsOf("ca_find")[2].args).toEqual(["ipa"]);
  });

  it("adds a CA and refreshes the list", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_find: findHandler,
        ca_add: ([cn], options) =>
          showOutput(
            caEntry(cn as string, {
              ipacasubjectdn: [options.ipacasubjectdn],
            }),
            cn as string
          ),
      },
    });
    render();
    await screen.findByRole("link", { name: "sub" });

    await user.click(byCy("certificate-authorities-button-add"));
    await findByCy("add-ca-modal");
    expect(byCy("modal-button-add")).toBeDisabled();
    await user.type(byCy("modal-textbox-ca-name"), "sub2");
    await user.type(byCy("modal-textbox-subject-dn"), "CN=Sub 2,O=IPA.TEST");
    await user.type(byCy("modal-textbox-description"), "Second");
    await user.click(byCy("modal-button-add"));

    expect(
      await screen.findByText('Certificate authority "sub2" added')
    ).toBeInTheDocument();
    const call = server.callsOf("ca_add")[0];
    expect(call.args).toEqual(["sub2"]);
    expect(call.options).toMatchObject({
      ipacasubjectdn: "CN=Sub 2,O=IPA.TEST",
      description: "Second",
    });
    await waitFor(() => expect(server.callsOf("ca_find")).toHaveLength(2));
    await waitFor(() =>
      expect(document.querySelector('[data-cy="add-ca-modal"]')).toBeNull()
    );
  });

  it("shows the server's subject DN error at the field", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_find: findHandler,
        ca_add: () =>
          rpcError(
            3009,
            "ValidationError",
            "invalid 'Subject DN': Unrecognized attributes: foo",
            { name: "Subject DN", error: "Unrecognized attributes: foo" }
          ),
      },
    });
    render();
    await screen.findByRole("link", { name: "sub" });
    await user.click(byCy("certificate-authorities-button-add"));
    await user.type(await findByCy("modal-textbox-ca-name"), "bad");
    await user.type(byCy("modal-textbox-subject-dn"), "FOO=bar");
    await user.click(byCy("modal-button-add"));

    const modal = byCy("add-ca-modal");
    expect(
      await within(modal).findAllByText(
        "invalid 'Subject DN': Unrecognized attributes: foo"
      )
    ).not.toHaveLength(0);
    expect(byCy("modal-textbox-subject-dn")).toHaveAttribute(
      "aria-invalid",
      "true"
    );
    expect(byCy("add-ca-modal-error")).toBeInTheDocument();
  });

  it("disables and deletes the selected CAs in one batch", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_find: findHandler,
        ca_disable: ([cn]) => ({ result: true, value: cn }),
        ca_del: ([cn]) => ({ result: { failed: [] }, value: [cn] }),
      },
    });
    render();
    await selectRow(user, "sub");
    await user.click(byCy("certificate-authorities-button-delete"));
    const modal = await findByCy("delete-cas-modal");
    expect(within(modal).getByText("sub")).toBeInTheDocument();
    expect(byCy("modal-checkbox-disable-first")).toBeChecked();
    await user.click(byCy("modal-button-delete"));

    expect(
      await screen.findByText("Certificate authority deleted")
    ).toBeInTheDocument();
    const batch = server.callsOf("batch")[0];
    expect((batch.args as { method: string }[]).map((c) => c.method)).toEqual([
      "ca_disable",
      "ca_del",
    ]);
    expect(server.callsOf("ca_del")[0].args).toEqual(["sub"]);
  });

  it("keeps CAs the server refused to delete listed with the reason", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_find: findHandler,
        ca_del: () =>
          rpcError(
            4309,
            "ProtectedEntryError",
            "CA sub cannot be deleted/modified: Must be disabled first"
          ),
      },
    });
    render();
    await selectRow(user, "sub");
    await user.click(byCy("certificate-authorities-button-delete"));
    await findByCy("delete-cas-modal");
    await user.click(byCy("modal-checkbox-disable-first"));
    await user.click(byCy("modal-button-delete"));

    const error = await findByCy("delete-cas-modal-error");
    expect(error).toHaveTextContent(
      "Some certificate authorities could not be deleted"
    );
    expect(error).toHaveTextContent("Must be disabled first");
    expect(server.callsOf("ca_disable")).toHaveLength(0);
    expect(byCy("delete-cas-modal")).toBeInTheDocument();
  });

  it("enables and disables the selected CAs", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_find: findHandler,
        ca_enable: ([cn]) => ({ result: true, value: cn }),
        ca_disable: ([cn]) => ({ result: true, value: cn }),
      },
    });
    render();
    await selectRow(user, "sub");
    await user.click(byCy("certificate-authorities-button-disable"));
    await findByCy("disable-cas-modal");
    await user.click(byCy("modal-button-disable"));
    expect(
      await screen.findByText("Certificate authority disabled")
    ).toBeInTheDocument();
    expect(server.callsOf("ca_disable")[0].args).toEqual(["sub"]);

    await selectRow(user, "sub");
    await user.click(byCy("certificate-authorities-button-enable"));
    await findByCy("enable-cas-modal");
    await user.click(byCy("modal-button-enable"));
    expect(
      await screen.findByText("Certificate authority enabled")
    ).toBeInTheDocument();
    expect(server.callsOf("ca_enable")[0].args).toEqual(["sub"]);
  });

  it("shows a load error with the server's message", async () => {
    server = mockIpaServer({
      handlers: {
        ca_find: () => rpcError(4001, "NotFound", "CA is not configured"),
      },
    });
    render();
    const alert = await findByCy("certificate-authorities-error");
    expect(alert).toHaveTextContent("Cannot load the certificate authorities");
    expect(alert).toHaveTextContent("CA is not configured");
  });
});
