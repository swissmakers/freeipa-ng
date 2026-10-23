/**
 * Replacement of install/html/unauthorized.html: the page of the web UI
 * (route /unauthorized) and the static ErrorDocument shim
 * (public/unauthorized.html) that forwards to it.
 */
import React from "react";
import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import UnauthorizedPage from "src/pages/Login/UnauthorizedPage";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  MockIpaServerOptions,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { i18n } from "src/i18n";
import routes from "src/navigation/routes/login-pages";

let server: MockIpaServer | undefined;

afterEach(async () => {
  cleanup();
  server?.restore();
  server = undefined;
  await i18n.setLanguage("en");
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement;

const bootstrap = {
  config_show: () => showOutput({ ipasearchrecordslimit: ["100"] }),
  whoami: () => ({
    object: "user",
    command: "user_show/1",
    arguments: ["jdoe"],
  }),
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
    showOutput({ uid: ["jdoe"], cn: ["John Doe"], memberof_group: [] }),
  user_find: () => findOutput([]),
};

const pages = (
  <Routes>
    <Route path="/unauthorized" element={<UnauthorizedPage />} />
    <Route path="/login" element={<div data-cy="login-page" />} />
    <Route path="/browser-config" element={<div data-cy="browser-page" />} />
    <Route path="/" element={<div data-cy="landing-page" />} />
  </Routes>
);

const renderPage = (
  options: MockIpaServerOptions = {},
  metadata?: ReturnType<typeof adminMetadata>
) => {
  server = mockIpaServer(options);
  return renderWithProviders(pages, { route: "/unauthorized", metadata });
};

describe("UnauthorizedPage", () => {
  it("is a public route of the login-pages area", () => {
    expect(routes.publicRoutes?.map((r) => r.path)).toContain("unauthorized");
  });

  it("explains the Kerberos problem and links the browser setup", async () => {
    renderPage();
    expect(
      screen.getByRole("heading", {
        name: "Unable to verify your Kerberos credentials",
      })
    ).toBeInTheDocument();
    expect(byCy("unauthorized-text")).toHaveTextContent(
      "valid Kerberos tickets (obtainable with kinit)"
    );
    expect(document.title).toContain(
      "Unable to verify your Kerberos credentials"
    );
    await userEvent.click(
      screen.getByRole("link", { name: "configure your browser" })
    );
    expect(byCy("browser-page")).toBeInTheDocument();
  });

  it("leads to the password login", async () => {
    renderPage();
    await userEvent.click(byCy("unauthorized-button-login"));
    expect(byCy("login-page")).toBeInTheDocument();
  });

  it("reports a failed Kerberos retry", async () => {
    renderPage({ kerberosOk: false });
    await userEvent.click(byCy("unauthorized-button-retry"));
    expect(
      await screen.findByText("Authentication with Kerberos failed.")
    ).toBeInTheDocument();
    expect(server!.requests.map((r) => r.url)).toEqual([
      "/ipa/session/login_kerberos",
    ]);
  });

  it("logs in with Kerberos and opens the application", async () => {
    const { store } = renderPage({ kerberosOk: true, handlers: bootstrap });
    await userEvent.click(byCy("unauthorized-button-retry"));
    await waitFor(() =>
      expect(store.getState().global.loggedInUser).toBe("jdoe")
    );
    await waitFor(() => expect(byCy("landing-page")).toBeInTheDocument());
  });

  it("offers to continue when the user is logged in", async () => {
    renderPage({}, adminMetadata());
    expect(screen.getByText("You are logged in.")).toBeInTheDocument();
    expect(byCy("unauthorized-button-retry")).toBeNull();
    await userEvent.click(byCy("unauthorized-button-continue"));
    expect(byCy("landing-page")).toBeInTheDocument();
  });

  it("follows the UI language", async () => {
    await i18n.setLanguage("de");
    renderPage();
    expect(
      await screen.findByRole("heading", {
        name: "Kerberos-Anmeldedaten konnten nicht überprüft werden",
      })
    ).toBeInTheDocument();
    expect(byCy("unauthorized-button-login")).toHaveTextContent(
      "Mit Passwort anmelden"
    );
  });
});

describe("public/unauthorized.html (Apache ErrorDocument 401)", () => {
  const shim = fs.readFileSync(
    path.resolve(__dirname, "../../../../public/unauthorized.html"),
    "utf8"
  );
  const base = import.meta.env.BASE_URL.replace(/\/$/, "");

  it("forwards to the page of the web UI", () => {
    const refresh = /<meta http-equiv="refresh" content="0; url=([^"]+)"/.exec(
      shim
    );
    expect(refresh?.[1]).toBe(`${base}/unauthorized`);
    expect(shim).toContain(`<a href="${base}/unauthorized">`);
  });

  it("works under the content security policy of /ipa", () => {
    // default-src 'none': no inline script, style or event handler
    expect(shim).not.toMatch(/<script|<style|style=|\son[a-z]+=/i);
  });

  it("is not mistaken for a refused session", () => {
    // the login page checks the session only for rpcserver.py's 401 page
    expect(shim).not.toContain("Invalid Authentication");
  });
});
