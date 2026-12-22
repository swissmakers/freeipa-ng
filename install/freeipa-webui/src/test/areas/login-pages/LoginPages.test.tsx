/**
 * Login, password reset, OTP sync, password migration and browser setup
 * pages (legacy LoginScreen.js, SyncOTPScreen.js, MigrateScreen.js,
 * ssbrowser.html). The form endpoints are answered by `endpoints` of the
 * mock server with the result headers of ipaserver/rpcserver.py and
 * install/migration/migration.py.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Navigate, Route, Routes, useLocation } from "react-router";
import LoginMainPage from "src/pages/Login/LoginMainPage";
import ResetPasswordPage from "src/pages/Login/ResetPasswordPage";
import SyncOtpPage from "src/pages/Login/SyncOtpPage";
import MigrationPage from "src/pages/Login/MigrationPage";
import SetupBrowserConfig from "src/pages/SetupBrowserConfig";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  MockIpaServerOptions,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import { i18n } from "src/i18n";
import { authApi } from "src/services/rpcAuth";
import { setupStore } from "src/store/store";

let server: MockIpaServer | undefined;

afterEach(async () => {
  cleanup();
  server?.restore();
  server = undefined;
  await i18n.setLanguage("en");
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

/** Initial data of a logged-in user (rpcAuth userMetadata). */
const bootstrap = (uid: string, cn: string) => ({
  config_show: () => showOutput({ ipasearchrecordslimit: ["100"] }),
  whoami: () => ({ object: "user", command: "user_show/1", arguments: [uid] }),
  env: () => ({
    result: { api_version: "2.257", version: "4.13.4", realm: "IPA.TEST" },
  }),
  dns_is_enabled: () => ({ result: true }),
  trustconfig_show: () => rpcError(4001, "NotFound", "no trust"),
  domainlevel_get: () => ({ result: 1 }),
  ca_is_enabled: () => ({ result: true }),
  vaultconfig_show: () => showOutput({}),
  kra_is_enabled: () => ({ result: true }),
  user_show: () =>
    showOutput({ uid: [uid], cn: [cn], memberof_group: ["ipausers"] }),
  user_find: () => findOutput([]),
});

/** Response of a form endpoint with result headers. */
const headers = (values: Record<string, string>, status = 200) =>
  new Response("", { status, headers: values });

/**
 * HTTP 401 of rpcserver.py (`_unauthorized_template`) for a session the
 * server refuses, as seen on webui1 for a disabled user.
 */
const refusedSession = (reason: string, message: string) => () =>
  new Response(
    `<html>\n<head>\n<title>401 Unauthorized</title>\n</head>\n<body>\n<h1>Invalid Authentication</h1>\n<p>\n<strong>${message}</strong>\n</p>\n</body>\n</html>`,
    {
      status: 401,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "X-IPA-Rejection-Reason": reason,
      },
    }
  );

/** Shows the router state, to check what a page keeps in the history. */
const LocationState = () => {
  const location = useLocation();
  return <span data-cy="location-state">{JSON.stringify(location.state)}</span>;
};

const pages = (
  <Routes>
    <Route path="/" element={<div data-cy="landing-page" />} />
    <Route
      path="/login"
      element={
        <>
          <LoginMainPage />
          <LocationState />
        </>
      }
    />
    <Route
      path="/back-to-hosts"
      element={
        <Navigate
          to="/login"
          state={{ from: "/hosts/web.ipa.test", notice: "migrated" }}
        />
      }
    />
    <Route path="/reset-password" element={<ResetPasswordPage />} />
    <Route path="/reset-password/:uid" element={<ResetPasswordPage />} />
    <Route path="/sync-otp" element={<SyncOtpPage />} />
    <Route path="/migration" element={<MigrationPage />} />
  </Routes>
);

const renderPages = (
  route: string,
  options: MockIpaServerOptions = {},
  store = setupStore()
) => {
  server = mockIpaServer(options);
  return renderWithProviders(pages, { route, store });
};

const type = async (cy: string, text: string) => userEvent.type(byCy(cy), text);

describe("LoginMainPage", () => {
  it("logs in with user name and password and loads the identity", async () => {
    const { store } = renderPages("/login", {
      handlers: bootstrap("jdoe", "John Doe"),
      passwordLogin: (user, password) => ({
        ok: user === "jdoe" && password === "Secret123",
      }),
    });
    await type("login-textbox-username", "jdoe");
    await type("login-textbox-password", "Secret123");
    await userEvent.click(byCy("login-button-login"));
    await waitFor(() =>
      expect(store.getState().global.loggedInUser).toBe("jdoe")
    );
    expect(server!.requests.map((r) => r.url)).toContain(
      "/ipa/session/login_password"
    );
    expect(server!.callsOf("whoami")).toHaveLength(1);
  });

  it("shows the rejection reason of the server", async () => {
    renderPages("/login", {
      passwordLogin: () => ({ ok: false, reason: "user-locked" }),
    });
    await type("login-textbox-username", "jdoe");
    await type("login-textbox-password", "wrong");
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText("The user account you entered is locked.")
    ).toBeInTheDocument();
    // the password is never kept after a failed attempt
    expect(byCy("login-textbox-password")).toHaveValue("");
  });

  it("marks both fields after an invalid password", async () => {
    renderPages("/login", {
      passwordLogin: () => ({ ok: false, reason: "invalid-password" }),
    });
    await type("login-textbox-username", "jdoe");
    await type("login-textbox-password", "wrong");
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText(
        "The password or username you entered is incorrect."
      )
    ).toBeInTheDocument();
    expect(byCy("login-textbox-username")).toHaveAttribute(
      "aria-invalid",
      "true"
    );
  });

  it("asks for the password when only the user name is given", async () => {
    renderPages("/login");
    await type("login-textbox-username", "jdoe");
    await userEvent.click(byCy("login-button-login"));
    expect(await screen.findByText("Enter the password.")).toBeInTheDocument();
    expect(server!.requests).toHaveLength(0);
  });

  it("offers Kerberos directly and keeps links within the account workflow", async () => {
    renderPages("/login", { kerberosOk: false });
    expect(
      await screen.findByRole("link", { name: "Set up Kerberos" })
    ).toHaveAttribute("href", "/browser-config");
    expect(screen.queryByRole("link", { name: /classic/i })).toBeNull();
    await userEvent.type(byCy("login-textbox-username"), "jdoe");
    await userEvent.click(byCy("login-button-kerberos"));
    expect(
      await screen.findByText("Authentication with Kerberos failed.")
    ).toBeInTheDocument();
  });

  it("tries Kerberos when user name and password are empty", async () => {
    renderPages("/login", { kerberosOk: false });
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText("Authentication with Kerberos failed.")
    ).toBeInTheDocument();
    expect(server!.requests.map((r) => r.url)).toEqual([
      "/ipa/session/login_kerberos",
    ]);
    expect(
      within(byCy("login-alert-error")).getByRole("link", {
        name: "configured the browser",
      })
    ).toHaveAttribute("href", "/browser-config");
  });

  it("logs in with a client certificate", async () => {
    const { store } = renderPages("/login", {
      handlers: bootstrap("jdoe", "John Doe"),
      endpoints: {
        "/ipa/session/login_x509": (query) =>
          new Response("", {
            status: query.get("username") === "jdoe" ? 200 : 401,
          }),
      },
    });
    await type("login-textbox-username", "jdoe");
    await userEvent.click(byCy("login-button-cert"));
    await waitFor(() =>
      expect(store.getState().global.loggedInUser).toBe("jdoe")
    );
  });

  it("continues on the reset page when the password expired", async () => {
    renderPages("/login", {
      passwordLogin: () => ({ ok: false, reason: "password-expired" }),
    });
    await type("login-textbox-username", "jdoe");
    await type("login-textbox-password", "Secret123");
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText(
        "Your password has expired. Please enter a new password."
      )
    ).toBeInTheDocument();
    expect(byCy("reset-password-textbox-username")).toHaveValue("jdoe");
    expect(byCy("reset-password-textbox-username")).toHaveAttribute("readonly");
    // the old password is not passed between the pages
    expect(byCy("reset-password-textbox-current-password")).toHaveValue("");
    expect(byCy("reset-password-button-reset-and-login")).toBeInTheDocument();
  });
});

describe("LoginMainPage: denied and refused sessions", () => {
  it("explains a malformed user name (rejection reason denied)", async () => {
    renderPages("/login", {
      passwordLogin: () => ({ ok: false, reason: "denied" }),
    });
    await type("login-textbox-username", "jdoe@A.TEST@B.TEST");
    await type("login-textbox-password", "Secret123");
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText("Login denied. Check the user name.")
    ).toBeInTheDocument();
    expect(byCy("login-textbox-username")).toHaveAttribute(
      "aria-invalid",
      "true"
    );
  });

  it("reports a disabled account after the Kerberos login", async () => {
    renderPages("/login", {
      kerberosOk: true,
      endpoints: {
        "/ipa/session/json": refusedSession(
          "account disabled",
          "Server is unwilling to perform: Account inactivated. Contact system administrator."
        ),
      },
    });
    await userEvent.click(byCy("login-button-login"));
    expect(
      await screen.findByText(
        "Your account is disabled. Contact your administrator."
      )
    ).toBeInTheDocument();
    expect(byCy("login-alert-detail")).toHaveTextContent(
      "Account inactivated. Contact system administrator."
    );
    // the reason was read without another re-authentication
    expect(
      server!.requests.filter((r) => r.url === "/ipa/session/json").length
    ).toBeGreaterThan(1);
  });

  it("explains a refused identity when the page opens", async () => {
    // Start-up: the browser's ticket was accepted, whoami refused (ACIError)
    server = mockIpaServer({
      kerberosOk: true,
      endpoints: {
        "/ipa/session/json": refusedSession(
          "denied",
          "Insufficient access: SASL(-14): authorization failure"
        ),
      },
    });
    const store = setupStore();
    await store.dispatch(authApi.endpoints.userMetadata.initiate());
    server.restore();
    renderPages(
      "/login",
      {
        endpoints: {
          "/ipa/session/json": refusedSession(
            "denied",
            "Insufficient access: SASL(-14): authorization failure"
          ),
        },
      },
      store
    );
    expect(
      await screen.findByText(/the server does not accept this identity/)
    ).toBeInTheDocument();
    expect(byCy("login-alert-detail")).toHaveTextContent(
      "Insufficient access: SASL(-14): authorization failure"
    );
    // no login attempt was made by the page
    expect(server!.requests.map((r) => r.url)).toEqual(["/ipa/session/json"]);
  });

  it("does not check the session after an ordinary 401", async () => {
    server = mockIpaServer({ unauthorized: true });
    const store = setupStore();
    await store.dispatch(authApi.endpoints.userMetadata.initiate());
    server.restore();
    renderPages("/login", { unauthorized: true }, store);
    await screen.findByText("Log in to your account");
    expect(server!.requests).toHaveLength(0);
    expect(byCy("login-alert-error")).toBeNull();
  });

  it("keeps the requested page in the history for after the login", async () => {
    renderPages("/back-to-hosts");
    expect(
      await screen.findByText(
        "Password migration was successful. You can now log in."
      )
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(byCy("location-state")).toHaveTextContent(
        JSON.stringify({ from: "/hosts/web.ipa.test" })
      )
    );
  });
});

describe("ResetPasswordPage", () => {
  const fill = async (otp = "") => {
    await type("reset-password-textbox-current-password", "Secret123");
    if (otp) await type("reset-password-textbox-otp", otp);
    await type("reset-password-textbox-new-password", "NewSecret123");
    await type("reset-password-textbox-verify-password", "NewSecret123");
  };

  it("changes an expired password and logs in with the new one", async () => {
    const changes: Record<string, string>[] = [];
    const logins: string[] = [];
    const { store } = renderPages("/login", {
      handlers: bootstrap("jdoe", "John Doe"),
      passwordLogin: (_user, password) => {
        logins.push(password);
        return password === "NewSecret123"
          ? { ok: true }
          : { ok: false, reason: "password-expired" };
      },
      endpoints: {
        "/ipa/session/change_password": (form) => {
          changes.push(Object.fromEntries(form.entries()));
          return headers({ "X-IPA-Pwchange-Result": "ok" });
        },
      },
    });
    await type("login-textbox-username", "jdoe");
    await type("login-textbox-password", "Secret123");
    await userEvent.click(byCy("login-button-login"));
    await screen.findByText(
      "Your password has expired. Please enter a new password."
    );
    await fill();
    await userEvent.click(byCy("reset-password-button-reset-and-login"));
    await waitFor(() =>
      expect(store.getState().global.loggedInUser).toBe("jdoe")
    );
    // "/" is the landing page of the identity (/reset-password does not
    // exist in the application: admins would see "not found")
    await waitFor(() => expect(byCy("landing-page")).toBeInTheDocument());
    expect(changes).toEqual([
      {
        user: "jdoe",
        old_password: "Secret123",
        new_password: "NewSecret123",
      },
    ]);
    expect(logins).toEqual(["Secret123", "NewSecret123"]);
  });

  it("shows the password policy error of the server", async () => {
    renderPages("/reset-password/jdoe", {
      endpoints: {
        "/ipa/session/change_password": () =>
          headers({
            "X-IPA-Pwchange-Result": "policy-error",
            // HTML-escaped by rpcserver.py
            "X-IPA-Pwchange-Policy-Error":
              "Constraint violation: Password is too short &amp; simple",
          }),
      },
    });
    await fill();
    await userEvent.click(byCy("reset-password-button-reset"));
    expect(
      await screen.findByText(
        "The new password was rejected by the password policy."
      )
    ).toBeInTheDocument();
    expect(byCy("reset-password-policy-error")).toHaveTextContent(
      "Constraint violation: Password is too short & simple"
    );
    expect(byCy("reset-password-textbox-new-password")).toHaveValue("");
  });

  it("returns to the login page after a change with a one-time password", async () => {
    let form: Record<string, string> = {};
    renderPages("/reset-password/jdoe", {
      endpoints: {
        "/ipa/session/change_password": (body) => {
          form = Object.fromEntries(body.entries());
          return headers({ "X-IPA-Pwchange-Result": "ok" });
        },
      },
    });
    await fill("123456");
    await userEvent.click(byCy("reset-password-button-reset"));
    expect(
      await screen.findByText(
        "Password changed. Log in with your new password and a new one-time password."
      )
    ).toBeInTheDocument();
    expect(form.otp).toBe("123456");
    expect(byCy("login-textbox-username")).toHaveValue("jdoe");
  });

  it("does not submit while the new passwords differ", async () => {
    renderPages("/reset-password/jdoe");
    await type("reset-password-textbox-current-password", "Secret123");
    await type("reset-password-textbox-new-password", "NewSecret123");
    await type("reset-password-textbox-verify-password", "Other");
    expect(byCy("reset-password-verify-mismatch")).toHaveTextContent(
      "The passwords must match."
    );
    expect(byCy("reset-password-button-reset")).toBeDisabled();
  });
});

describe("SyncOtpPage", () => {
  it("synchronizes the token and returns to the login page", async () => {
    let form: Record<string, string> = {};
    renderPages("/sync-otp", {
      endpoints: {
        "/ipa/session/sync_token": (body) => {
          form = Object.fromEntries(body.entries());
          return headers({ "X-IPA-TokenSync-Result": "ok" });
        },
      },
    });
    await type("sync-otp-textbox-username", "jdoe");
    await type("sync-otp-textbox-password", "Secret123");
    await type("sync-otp-textbox-first-otp", "111111");
    await type("sync-otp-textbox-second-otp", "222222");
    await type("sync-otp-textbox-token-id", "token1");
    await userEvent.click(byCy("sync-otp-button-sync"));
    expect(
      await screen.findByText("OTP token synced successfully.")
    ).toBeInTheDocument();
    expect(byCy("login-alert-notice")).toBeInTheDocument();
    expect(form).toEqual({
      user: "jdoe",
      password: "Secret123",
      first_code: "111111",
      second_code: "222222",
      token: "token1",
    });
  });

  it("reports rejected codes and clears them", async () => {
    renderPages("/sync-otp", {
      endpoints: {
        "/ipa/session/sync_token": () =>
          headers({ "X-IPA-TokenSync-Result": "invalid-credentials" }),
      },
    });
    await type("sync-otp-textbox-username", "jdoe");
    await type("sync-otp-textbox-password", "Secret123");
    await type("sync-otp-textbox-first-otp", "111111");
    await type("sync-otp-textbox-second-otp", "222222");
    await userEvent.click(byCy("sync-otp-button-sync"));
    expect(
      await screen.findByText(
        "Token sync rejected. The username, password or token codes are not correct."
      )
    ).toBeInTheDocument();
    expect(byCy("sync-otp-textbox-first-otp")).toHaveValue("");
    expect(byCy("sync-otp-textbox-username")).toHaveValue("jdoe");
  });
});

describe("MigrationPage", () => {
  it("migrates the password and opens the login page", async () => {
    let form: Record<string, string> = {};
    renderPages("/migration", {
      endpoints: {
        "/ipa/migration/migration.py": (body) => {
          form = Object.fromEntries(body.entries());
          return headers({ "X-IPA-Migrate-Result": "ok" });
        },
      },
    });
    await type("migration-textbox-username", "olduser");
    await type("migration-textbox-password", "OldSecret");
    await userEvent.click(byCy("migration-button-migrate"));
    expect(
      await screen.findByText("Password migration was successful")
    ).toBeInTheDocument();
    expect(form).toEqual({ username: "olduser", password: "OldSecret" });
    await userEvent.click(byCy("migration-button-login"));
    expect(
      await screen.findByText(
        "Password migration was successful. You can now log in."
      )
    ).toBeInTheDocument();
    expect(byCy("login-textbox-username")).toHaveValue("olduser");
  });

  it("shows why the migration failed", async () => {
    renderPages("/migration", {
      endpoints: {
        "/ipa/migration/migration.py": () =>
          headers({ "X-IPA-Migrate-Result": "invalid-password" }),
      },
    });
    await type("migration-textbox-username", "olduser");
    await type("migration-textbox-password", "wrong");
    await userEvent.click(byCy("migration-button-migrate"));
    expect(
      await screen.findByText(
        "The password or username you entered is incorrect."
      )
    ).toBeInTheDocument();
    expect(byCy("migration-textbox-password")).toHaveValue("");
  });
});

describe("SetupBrowserConfig", () => {
  it("explains the browser setup in the UI language", async () => {
    await i18n.setLanguage("de");
    renderWithProviders(<SetupBrowserConfig />, { route: "/browser-config" });
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "Kerberos für den Browser einrichten",
      })
    ).toBeInTheDocument();
    expect(screen.getByText(window.location.origin)).toBeVisible();
    expect(
      screen.getByText("network.negotiate-auth.trusted-uris")
    ).toBeVisible();
    for (const browser of ["Chrome", "Edge"]) {
      const choice = screen.getByRole("button", { name: browser });
      await userEvent.click(choice);
      expect(choice).toHaveAttribute("aria-pressed", "true");
      expect(screen.getByText(window.location.hostname)).toBeVisible();
      expect(screen.getByText("AuthServerAllowlist")).toBeVisible();
      expect(
        screen.getByText(browser.toLowerCase() + "://policy")
      ).toBeVisible();
    }
    expect(screen.queryByText("Internet Explorer")).toBeNull();
    expect(
      screen.getByRole("link", { name: "CA-Zertifikat herunterladen" })
    ).toHaveAttribute("href", "/ipa/config/ca.crt");
    expect(screen.getByRole("link", { name: "Zur Anmeldung" })).toHaveAttribute(
      "href",
      "/login"
    );
  });
});
