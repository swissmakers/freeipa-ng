/**
 * ID override user/group details (legacy idviews.js idoverrideuser and
 * idoverridegroup details facets).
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
import { Route, Routes } from "react-router";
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
import IdOverrideDetails from "src/pages/IdOverrides/IdOverrideDetails";
import {
  CERT_BASE64,
  CERT_INFO,
  GROUP_OVERRIDE,
  SSH_KEY,
  USER_OVERRIDE,
} from "./fixtures";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const userHandlers = (
  overrides: Record<string, RpcHandler> = {}
): Record<string, RpcHandler> => ({
  idoverrideuser_show: ([, anchor]) =>
    showOutput(USER_OVERRIDE, anchor as string),
  cert_find: () =>
    findOutput([{ ...CERT_INFO, subject: "CN=John Doe,O=IPA.TEST" }]),
  ca_find: () => findOutput([{ cn: ["ipa"] }]),
  ...overrides,
});

const renderPage = (route: string) =>
  renderWithProviders(
    <Routes>
      <Route
        path="/id-views/:cn/override-users/:anchor"
        element={<IdOverrideDetails kind="user" />}
      />
      <Route
        path="/id-views/:cn/override-groups/:anchor"
        element={<IdOverrideDetails kind="group" />}
      />
      <Route
        path="/id-views/:cn/override-users"
        element={<div>user overrides list</div>}
      />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

/** Options of a command without the API version set by the baseQuery. */
const sentOptions = (call: RecordedCall) => {
  const options = { ...call.options };
  delete options.version;
  return options;
};

const input = (label: string) =>
  screen.getByLabelText(label, { selector: "input,textarea" }) as
    | HTMLInputElement
    | HTMLTextAreaElement;

const waitForForm = () =>
  waitFor(() => expect(input("User login").value).toBe("jdoe_login"));

describe("ID override user details", { timeout: 40000 }, () => {
  it("shows the override, links the IPA user, keys and certificates", async () => {
    server = mockIpaServer({ handlers: userHandlers() });
    renderPage("/id-views/view1/override-users/jdoe");

    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "User ID override:jdoe"
    );
    await waitForForm();
    expect(input("GECOS").value).toBe("John");
    expect(input("UID").value).toBe("7000");
    expect(input("Login shell").value).toBe("/bin/zsh");
    expect(input("Home directory").value).toBe("/home/jdoe");

    expect(screen.getByRole("link", { name: "jdoe" })).toHaveAttribute(
      "href",
      "/active-users/jdoe"
    );
    // breadcrumb back to the overrides of the view
    expect(screen.getByRole("link", { name: "view1" })).toHaveAttribute(
      "href",
      "/id-views/view1/override-users"
    );
    expect(
      screen.getByText(USER_OVERRIDE.sshpubkeyfp[0] as string)
    ).toBeInTheDocument();
    expect(await screen.findByText("John Doe")).toBeInTheDocument();
    expect(screen.getByText(CERT_INFO.serial_number)).toBeInTheDocument();

    const show = server.callsOf("idoverrideuser_show")[0];
    expect(show.args).toEqual(["view1", "jdoe"]);
    expect(show.options).toEqual(
      expect.objectContaining({ all: true, rights: true })
    );
    const certFind = server.callsOf("cert_find")[0];
    expect(certFind.inBatch).toBe(true);
    expect(sentOptions(certFind)).toEqual({
      certificate: CERT_BASE64,
      all: true,
    });
  });

  it("saves only the changed attributes with idoverrideuser_mod", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_mod: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    fireEvent.change(input("GECOS"), { target: { value: "John D." } });
    fireEvent.change(input("UID"), { target: { value: "7001" } });
    fireEvent.change(input("Description"), { target: { value: "  " } });
    expect(save).toBeEnabled();
    fireEvent.click(save);

    await waitFor(() =>
      expect(server!.callsOf("idoverrideuser_mod")).toHaveLength(1)
    );
    const mod = server.callsOf("idoverrideuser_mod")[0];
    expect(mod.args).toEqual(["view1", "jdoe"]);
    expect(sentOptions(mod)).toEqual({ gecos: "John D.", uidnumber: "7001" });
    expect(
      await screen.findByText('User ID override "jdoe" modified')
    ).toBeInTheDocument();
  });

  it("clears a value with an empty string and reverts edits", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_mod: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    fireEvent.change(input("Login shell"), { target: { value: "/bin/ksh" } });
    fireEvent.click(screen.getByRole("button", { name: "Revert" }));
    expect(input("Login shell").value).toBe("/bin/zsh");

    fireEvent.change(input("Login shell"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(server!.callsOf("idoverrideuser_mod")).toHaveLength(1)
    );
    expect(sentOptions(server.callsOf("idoverrideuser_mod")[0])).toEqual({
      loginshell: "",
    });
  });

  it("does not save invalid UID/GID numbers", async () => {
    server = mockIpaServer({ handlers: userHandlers() });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    fireEvent.change(input("GID"), { target: { value: "12a" } });
    expect(
      screen.getByText("Enter a whole number (0 or greater).")
    ).toBeInTheDocument();
    expect(input("GID")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("edits SSH public keys and saves them with the form", async () => {
    const newKey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ new@example";
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_mod: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    // show the saved key
    fireEvent.click(
      screen.getByRole("button", { name: "Show SSH public key 1" })
    );
    const showModal = await screen.findByRole("dialog");
    expect(
      (
        within(showModal).getByLabelText(
          "SSH public key"
        ) as HTMLTextAreaElement
      ).value
    ).toBe(SSH_KEY);
    // footer button (the header's X is also called "Close")
    fireEvent.click(
      showModal.querySelector("[data-cy='modal-button-close']") as HTMLElement
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // remove it and add another one
    fireEvent.click(
      screen.getByRole("button", { name: "Remove SSH public key 1" })
    );
    expect(screen.getByText("No SSH public keys")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add key" }));
    const addModal = await screen.findByRole("dialog");
    const setButton = within(addModal).getByRole("button", { name: "Set" });
    expect(setButton).toBeDisabled();
    fireEvent.change(within(addModal).getByLabelText(/SSH public key/), {
      target: { value: newKey },
    });
    fireEvent.click(setButton);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.getByText("Not saved")).toBeInTheDocument();
    // the dialog's form did not submit the settings form
    expect(server.callsOf("idoverrideuser_mod")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(server!.callsOf("idoverrideuser_mod")).toHaveLength(1)
    );
    expect(sentOptions(server.callsOf("idoverrideuser_mod")[0])).toEqual({
      ipasshpubkey: [newKey],
    });
  });

  it("adds a PEM certificate with idoverrideuser_add_cert", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_add_cert: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    fireEvent.click(screen.getByRole("button", { name: "Add certificate" }));
    const modal = await screen.findByRole("dialog");
    const textarea = within(modal).getByLabelText(/Certificate/);
    fireEvent.change(textarea, { target: { value: "not a certificate!" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    expect(
      await within(modal).findByText(
        "The text is not a certificate in base64 or PEM format."
      )
    ).toBeInTheDocument();
    expect(server.callsOf("idoverrideuser_add_cert")).toHaveLength(0);

    fireEvent.change(textarea, {
      target: {
        value:
          "-----BEGIN CERTIFICATE-----\n" +
          CERT_BASE64.slice(0, 64) +
          "\n" +
          CERT_BASE64.slice(64) +
          "\n-----END CERTIFICATE-----\n",
      },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Add" }));
    await waitFor(() =>
      expect(server!.callsOf("idoverrideuser_add_cert")).toHaveLength(1)
    );
    const call = server.callsOf("idoverrideuser_add_cert")[0];
    expect(call.args).toEqual(["view1", "jdoe"]);
    expect(sentOptions(call)).toEqual({ usercertificate: [CERT_BASE64] });
    expect(
      await screen.findByText('Certificate added to "jdoe"')
    ).toBeInTheDocument();
    // not the settings form
    expect(server.callsOf("idoverrideuser_mod")).toHaveLength(0);
  });

  it("removes a certificate with idoverrideuser_remove_cert", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_remove_cert: ([, anchor]) =>
          showOutput(USER_OVERRIDE, anchor as string),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await screen.findByText("John Doe");

    fireEvent.click(
      screen.getByRole("button", { name: "Actions for certificate John Doe" })
    );
    fireEvent.click(await screen.findByRole("menuitem", { name: "Remove" }));
    const modal = await screen.findByRole("dialog");
    expect(modal).toHaveTextContent(CERT_INFO.serial_number);
    fireEvent.click(within(modal).getByRole("button", { name: "Remove" }));

    await waitFor(() =>
      expect(server!.callsOf("idoverrideuser_remove_cert")).toHaveLength(1)
    );
    expect(
      sentOptions(server.callsOf("idoverrideuser_remove_cert")[0])
    ).toEqual({ usercertificate: [CERT_BASE64] });
    expect(
      await screen.findByText('Certificate removed from "jdoe"')
    ).toBeInTheDocument();
  });

  it("deletes the override and returns to the view's overrides", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_del: () => ({
          result: { failed: [] },
          value: ["jdoe"],
          summary: 'Deleted User ID override "jdoe"',
        }),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    fireEvent.click(screen.getByRole("button", { name: "More actions" }));
    fireEvent.click(await screen.findByRole("menuitem", { name: "Delete" }));
    const modal = await screen.findByRole("dialog");
    expect(modal).toHaveTextContent(
      'Delete the ID override of user "jdoe" in ID view "view1"?'
    );
    fireEvent.click(within(modal).getByRole("button", { name: "Delete" }));

    expect(await screen.findByText("user overrides list")).toBeInTheDocument();
    expect(server.callsOf("idoverrideuser_del")[0].args).toEqual([
      "view1",
      "jdoe",
    ]);
  });

  it("does not link AD users of the Default Trust View", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_show: () =>
          showOutput(
            {
              ...USER_OVERRIDE,
              ipaanchoruuid: ["aduser@ad.test"],
              ipaoriginaluid: ["aduser@ad.test"],
              usercertificate: [],
            },
            "aduser@ad.test"
          ),
      }),
    });
    renderPage(
      "/id-views/Default%20Trust%20View/override-users/aduser%40ad.test"
    );
    await waitForForm();

    expect(server.callsOf("idoverrideuser_show")[0].args).toEqual([
      "Default Trust View",
      "aduser@ad.test",
    ]);
    expect(screen.queryByRole("link", { name: "aduser@ad.test" })).toBeNull();
    expect(
      document.querySelector("[data-cy='idoverrideuser-tab-settings-anchor']")
    ).toHaveTextContent("aduser@ad.test");
    expect(screen.getByText("No certificates")).toBeInTheDocument();
  });

  it("shows attributes without write right read-only", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_show: ([, anchor]) =>
          showOutput(
            {
              ...USER_OVERRIDE,
              attributelevelrights: { objectclass: "rsc", gecos: "rscwo" },
            },
            anchor as string
          ),
      }),
    });
    renderPage("/id-views/view1/override-users/jdoe");
    await waitForForm();

    expect(input("User login")).toHaveAttribute("readonly");
    expect(input("GECOS")).not.toHaveAttribute("readonly");
    expect(screen.getByRole("button", { name: "Add key" })).toBeDisabled();
    expect(
      screen.getByRole("button", { name: "Add certificate" })
    ).toBeDisabled();
  });

  it("shows a not-found state for an unknown override", async () => {
    server = mockIpaServer({
      handlers: userHandlers({
        idoverrideuser_show: () =>
          rpcError(4001, "NotFound", "nobody: User ID override not found"),
      }),
    });
    renderPage("/id-views/view1/override-users/nobody");

    expect(
      await screen.findByText("User ID override not found")
    ).toBeInTheDocument();
    expect(
      screen.getByText('ID view "view1" has no override of user "nobody".')
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Back to ID view view1" })
    ).toHaveAttribute("href", "/id-views/view1/override-users");
  });
});

describe("ID override group details", { timeout: 40000 }, () => {
  it("shows and saves a group override with idoverridegroup_mod", async () => {
    server = mockIpaServer({
      handlers: {
        idoverridegroup_show: ([, anchor]) =>
          showOutput(GROUP_OVERRIDE, anchor as string),
        idoverridegroup_mod: ([, anchor]) =>
          showOutput(GROUP_OVERRIDE, anchor as string),
      },
    });
    renderPage("/id-views/view1/override-groups/admins");

    await waitFor(() => expect(input("Group name").value).toBe("admins_view"));
    expect(input("GID").value).toBe("777777");
    expect(screen.getByRole("link", { name: "admins" })).toHaveAttribute(
      "href",
      "/user-groups/admins"
    );
    expect(screen.queryByText("SSH public keys")).toBeNull();
    expect(screen.queryByText("Certificates")).toBeNull();

    fireEvent.change(input("Group name"), { target: { value: "adm2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(server!.callsOf("idoverridegroup_mod")).toHaveLength(1)
    );
    const mod = server.callsOf("idoverridegroup_mod")[0];
    expect(mod.args).toEqual(["view1", "admins"]);
    expect(sentOptions(mod)).toEqual({ cn: "adm2" });
    expect(
      await screen.findByText('Group ID override "admins" modified')
    ).toBeInTheDocument();
    // no certificate lookups for groups
    expect(server.callsOf("cert_find")).toHaveLength(0);
  });

  it("shows the server error when saving fails", async () => {
    server = mockIpaServer({
      handlers: {
        idoverridegroup_show: ([, anchor]) =>
          showOutput(GROUP_OVERRIDE, anchor as string),
        idoverridegroup_mod: () =>
          rpcError(
            3009,
            "ValidationError",
            "invalid 'gid': must be an integer"
          ),
      },
    });
    renderPage("/id-views/view1/override-groups/admins");
    await waitFor(() => expect(input("GID").value).toBe("777777"));

    fireEvent.change(input("GID"), { target: { value: "5" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(
      await screen.findByText("invalid 'gid': must be an integer")
    ).toBeInTheDocument();
    // the edit is kept
    expect(input("GID").value).toBe("5");
  });
});
