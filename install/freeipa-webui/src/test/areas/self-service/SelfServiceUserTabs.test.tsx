/**
 * Own user page and other users' pages in the self-service profile
 * (/active-users/:uid for non-admin identities).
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
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import {
  adminMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import SelfServiceUserTabs from "src/pages/SelfService/SelfServiceUserTabs";
// The core page switches to the self-service variant by menu profile
import ActiveUsersTabs from "src/pages/ActiveUsers/ActiveUsersTabs";
import {
  OTHER_RIGHTS,
  OWN_RIGHTS,
  userEntry,
  userPageHandlers,
} from "./fixtures";

configure({ asyncUtilTimeout: 15000 });

const TIMEOUT = 30000;

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement | null;

const findCy = (value: string) =>
  waitFor(
    () => {
      const element = byCy(value);
      if (!element) throw new Error(`no [data-cy='${value}']`);
      return element;
    },
    { timeout: TIMEOUT }
  );

const users = () => ({
  jdoe: userEntry("jdoe", OWN_RIGHTS),
  admin: userEntry("admin", OTHER_RIGHTS, {
    cn: ["Administrator"],
    givenname: undefined,
    memberof_group: ["admins", "trust admins"],
  }),
});

const renderUserPage = (
  uid: string,
  memberof = "",
  overrides: Parameters<typeof selfServiceMetadata>[0] = {}
) =>
  renderWithProviders(
    <Routes>
      <Route path="/profile" element={<div>Own profile redirect</div>} />
      <Route
        path="/active-users/:uid"
        element={<SelfServiceUserTabs memberof={memberof} />}
      />
      <Route
        path="/active-users/:uid/memberof_group"
        element={<SelfServiceUserTabs memberof="group" />}
      />
    </Routes>,
    {
      route: "/active-users/" + uid + (memberof ? "/memberof_" + memberof : ""),
      metadata: selfServiceMetadata(overrides),
    }
  );

/** IPA generalized time of a date ("20261025120000Z"). */
const generalizedTime = (date: Date) =>
  date
    .toISOString()
    .replace(/[-:T]/g, "")
    .replace(/\.\d+Z$/, "Z");

describe("SelfServiceUserTabs: own user", () => {
  it(
    "edits the attributes the ACIs allow and saves only the changes",
    async () => {
      const entries = users();
      server = mockIpaServer({
        handlers: {
          ...userPageHandlers(entries),
          user_mod: (args, options) => {
            Object.assign(entries.jdoe, { loginshell: [options.loginshell] });
            return showOutput(entries.jdoe, String((args as string[])[0]));
          },
        },
      });
      renderUserPage("jdoe");

      const shell = (await findCy(
        "user-tab-settings-textbox-loginshell"
      )) as HTMLInputElement;
      expect(shell).not.toHaveAttribute("readonly");
      // rights "rsc": read-only
      const home = byCy(
        "user-tab-settings-textbox-homedirectory"
      ) as HTMLInputElement;
      expect(home).toHaveAttribute("readonly");
      expect(byCy("user-tab-settings-read-only")).toBeNull();
      expect(
        screen.getByRole("heading", { level: 1, name: "John Doe" })
      ).toBeInTheDocument();

      expect(screen.queryByRole("link", { name: "Users" })).toBeNull();

      // policies the user may not read are not shown
      expect(screen.queryByText("Password policy")).toBeNull();
      expect(screen.queryByText("Kerberos ticket policy")).toBeNull();

      const save = byCy("user-tab-settings-button-save") as HTMLButtonElement;
      expect(save).toBeDisabled();
      fireEvent.change(shell, { target: { value: "/bin/bash" } });
      await waitFor(() => expect(save).toBeEnabled());
      fireEvent.click(save);

      await waitFor(() => expect(server!.callsOf("user_mod")).toHaveLength(1));
      const call = server!.callsOf("user_mod")[0];
      expect(call.args).toEqual(["jdoe"]);
      expect(call.options.loginshell).toBe("/bin/bash");
      expect(call.options).not.toHaveProperty("uid");
      expect(call.options).not.toHaveProperty("homedirectory");
      expect(await findCy("self-service-user-saved")).toBeInTheDocument();
    },
    TIMEOUT
  );

  it(
    "offers the self-service actions of the own entry",
    async () => {
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      renderUserPage("jdoe");

      expect(await findCy("user-tab-settings-change-password")).toBeEnabled();
      fireEvent.click(await findCy("user-tab-settings-kebab"));
      expect(byCy("user-tab-settings-kebab-add-otp-token")).not.toBeNull();
      expect(byCy("user-tab-settings-kebab-new-certificate")).not.toBeNull();
      expect(
        byCy("user-tab-settings-kebab-auto-assign-subordinate-ids")
      ).not.toBeNull();
      // admin actions do not exist in self-service
      for (const admin of ["delete", "disable", "enable", "unlock"]) {
        expect(byCy("user-tab-settings-kebab-" + admin)).toBeNull();
      }
    },
    TIMEOUT
  );

  it(
    "changes the own password with the current password and OTP",
    async () => {
      server = mockIpaServer({
        handlers: {
          ...userPageHandlers(users()),
          passwd: () => ({
            result: true,
            value: "jdoe@IPA.TEST",
            summary: 'Changed password for "jdoe@IPA.TEST"',
          }),
        },
      });
      renderUserPage("jdoe");

      fireEvent.click(await findCy("user-tab-settings-change-password"));
      await findCy("change-password-modal");
      const submit = byCy(
        "change-password-modal-button-change"
      ) as HTMLButtonElement;
      expect(submit).toBeDisabled();

      fireEvent.change(
        byCy("change-password-modal-textbox-current-password")!,
        { target: { value: "Secret123" } }
      );
      fireEvent.change(byCy("change-password-modal-textbox-new-password")!, {
        target: { value: "NewSecret123" },
      });
      fireEvent.change(byCy("change-password-modal-textbox-verify-password")!, {
        target: { value: "Mismatch" },
      });
      expect(
        screen.getByText("The passwords do not match.")
      ).toBeInTheDocument();
      expect(submit).toBeDisabled();

      fireEvent.change(byCy("change-password-modal-textbox-verify-password")!, {
        target: { value: "NewSecret123" },
      });
      fireEvent.change(byCy("change-password-modal-textbox-otp")!, {
        target: { value: "123456" },
      });
      expect(submit).toBeEnabled();
      fireEvent.click(submit);

      await waitFor(() => expect(server!.callsOf("passwd")).toHaveLength(1));
      const call = server!.callsOf("passwd")[0];
      expect(call.args).toEqual(["jdoe"]);
      expect(call.options).toMatchObject({
        password: "NewSecret123",
        current_password: "Secret123",
        otp: "123456",
      });
      expect(await findCy("self-service-password-changed")).toBeInTheDocument();
      await waitFor(() => expect(byCy("change-password-modal")).toBeNull());
    },
    TIMEOUT
  );

  it(
    "keeps the password dialog open and shows the server error",
    async () => {
      server = mockIpaServer({
        handlers: {
          ...userPageHandlers(users()),
          passwd: () =>
            rpcError(
              4203,
              "DatabaseError",
              "Constraint violation: Too soon to change password"
            ),
        },
      });
      renderUserPage("jdoe");

      fireEvent.click(await findCy("user-tab-settings-change-password"));
      await findCy("change-password-modal");
      for (const [field, value] of [
        ["current-password", "Secret123"],
        ["new-password", "NewSecret123"],
        ["verify-password", "NewSecret123"],
      ]) {
        fireEvent.change(byCy(`change-password-modal-textbox-${field}`)!, {
          target: { value },
        });
      }
      fireEvent.click(byCy("change-password-modal-button-change")!);

      expect(
        await screen.findByText(
          "Constraint violation: Too soon to change password"
        )
      ).toBeInTheDocument();
      expect(byCy("change-password-modal")).not.toBeNull();
      // no OTP entered: the option is not sent
      expect(server!.callsOf("passwd")[0].options).not.toHaveProperty("otp");
    },
    TIMEOUT
  );
});

describe("SelfServiceUserTabs: password expiration", () => {
  const NOTIFY_4_DAYS = {
    ipaServerConfiguration: {
      ipasearchrecordslimit: ["100"],
      ipapwdexpadvnotify: ["4"],
    },
  };

  it(
    "warns when the own password expires within the notification period",
    async () => {
      const entries = users();
      // two and a half days from now: "expires in 2 days" (legacy rounds down)
      const soon = new Date(Date.now() + 2.5 * 86400000);
      entries.jdoe.krbpasswordexpiration = [
        { __datetime__: generalizedTime(soon) },
      ];
      // another user's expiration is not the logged-in user's business
      entries.admin.krbpasswordexpiration = [
        { __datetime__: generalizedTime(soon) },
      ];
      server = mockIpaServer({ handlers: userPageHandlers(entries) });
      renderUserPage("jdoe", "", NOTIFY_4_DAYS);

      const notice = await findCy("self-service-password-expiry");
      expect(notice).toHaveTextContent("Your password expires in 2 days.");
      fireEvent.click(byCy("self-service-password-expiry-change")!);
      expect(await findCy("change-password-modal")).toBeInTheDocument();

      cleanup();
      server.restore();
      server = mockIpaServer({ handlers: userPageHandlers(entries) });
      renderUserPage("admin", "", NOTIFY_4_DAYS);
      expect(
        await screen.findByText("Own profile redirect")
      ).toBeInTheDocument();
      expect(byCy("self-service-password-expiry")).toBeNull();
    },
    TIMEOUT
  );

  it(
    "says nothing while the expiration is further away",
    async () => {
      // fixture: expires 2027-01-21
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      renderUserPage("jdoe", "", NOTIFY_4_DAYS);
      await findCy("user-tab-settings-textbox-loginshell");
      expect(byCy("self-service-password-expiry")).toBeNull();
    },
    TIMEOUT
  );
});

describe("SelfServiceUserTabs: other users", () => {
  it("blocks another user's deep link before issuing an RPC", async () => {
    server = mockIpaServer({ handlers: userPageHandlers(users()) });
    renderUserPage("admin");
    expect(await screen.findByText("Own profile redirect")).toBeInTheDocument();
    expect(server.callsOf("user_show")).toHaveLength(0);
    expect(server.callsOf("user_find")).toHaveLength(0);
  });

  it(
    "shows 'not found' for a user that does not exist",
    async () => {
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      renderUserPage("nobody");
      expect(
        await screen.findByText("Own profile redirect")
      ).toBeInTheDocument();
    },
    TIMEOUT
  );
});

describe("SelfServiceUserTabs: memberships", () => {
  it(
    "lists direct and indirect memberships read-only",
    async () => {
      const entries = users();
      Object.assign(entries.jdoe, {
        memberof_group: ["ipausers", "developers"],
        memberofindirect_group: ["engineering"],
        memberof_hbacrule: ["allow_ssh"],
      });
      server = mockIpaServer({ handlers: userPageHandlers(entries) });
      renderUserPage("jdoe", "group");

      const table = await findCy("user-memberof-tab-group");
      expect(table).toBeInTheDocument();
      expect(await screen.findByText("developers")).toBeInTheDocument();
      expect(screen.getByText("ipausers")).toBeInTheDocument();
      expect(screen.queryByText("engineering")).toBeNull();

      fireEvent.click(
        within(byCy("memberof-button-indirect")!).getByRole("button")
      );
      expect(await screen.findByText("engineering")).toBeInTheDocument();
      expect(screen.queryByText("developers")).toBeNull();

      // read-only: no add/delete in self-service
      expect(screen.queryByRole("button", { name: /^Add$/ })).toBeNull();
      expect(screen.queryByRole("button", { name: /^Delete$/ })).toBeNull();
    },
    TIMEOUT
  );
});

describe("ActiveUsersTabs (core route element)", () => {
  const renderAdminPage = (uid: string) => {
    const headings: string[] = [];
    renderWithProviders(
      <React.Profiler
        id="user-page"
        onRender={() => {
          document
            .querySelectorAll("h1")
            .forEach((title) => headings.push(title.textContent ?? ""));
        }}
      >
        <Routes>
          <Route
            path="/active-users/:uid"
            element={<ActiveUsersTabs memberof="" />}
          />
        </Routes>
      </React.Profiler>,
      { route: "/active-users/" + uid, metadata: adminMetadata() }
    );
    return headings;
  };

  it(
    "never commits the missing page while loading an existing user",
    async () => {
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      const headings = renderAdminPage("admin");
      await screen.findByRole("heading", { level: 1, name: /admin/i });
      expect(headings.some((title) => title.includes("admin"))).toBe(true);
      expect(headings).not.toContain("404: Page not found");
      expect(server.callsOf("ca_find")).toHaveLength(0);
      expect(server.callsOf("certprofile_find")).toHaveLength(0);
    },
    TIMEOUT
  );

  it(
    "shows a real missing user after the lookup",
    async () => {
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      renderAdminPage("nobody");
      expect(
        await screen.findByText("404: Page not found")
      ).toBeInTheDocument();
    },
    TIMEOUT
  );

  it(
    "offers a retry for a failed lookup without showing a missing page",
    async () => {
      const handlers = userPageHandlers(users());
      let failed = false;
      server = mockIpaServer({
        handlers: {
          ...handlers,
          user_show: (...args) => {
            if (failed) return handlers.user_show(...args);
            failed = true;
            return rpcError(2100, "ACIError", "Access denied");
          },
        },
      });
      const headings = renderAdminPage("admin");
      expect(await findCy("user-load-error")).toHaveTextContent(
        "Access denied"
      );
      fireEvent.click(await findCy("user-load-error-button-retry"));
      await screen.findByRole("heading", { level: 1, name: /admin/i });
      expect(byCy("user-load-error")).toBeNull();
      expect(headings).not.toContain("404: Page not found");
    },
    TIMEOUT
  );

  it(
    "renders the self-service variant for self-service users",
    async () => {
      server = mockIpaServer({ handlers: userPageHandlers(users()) });
      renderWithProviders(
        <React.Suspense fallback={<div>loading</div>}>
          <Routes>
            <Route
              path="/active-users/:uid"
              element={<ActiveUsersTabs memberof="" />}
            />
          </Routes>
        </React.Suspense>,
        { route: "/active-users/jdoe", metadata: selfServiceMetadata() }
      );
      expect(
        await screen.findByRole(
          "heading",
          { level: 1, name: "John Doe" },
          { timeout: 15000 }
        )
      ).toBeInTheDocument();
      expect(byCy("user-tab-settings-kebab-delete")).toBeNull();
    },
    TIMEOUT
  );
});
