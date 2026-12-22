import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, screen, waitFor } from "@testing-library/react";
import UserMenu from "./UserMenu";
import ThemeToggle from "./ThemeToggle";
import {
  adminMetadata,
  adUserMetadata,
  renderWithProviders,
} from "src/test/render";
import { mockIpaServer, MockIpaServer } from "src/test/rpcMock";
import {
  getPreferences,
  resetPreferencesForTests,
} from "src/preferences/preferences";
import { DARK_THEME_CLASS } from "src/theme/theme";
import { i18n } from "src/i18n";
import {
  isKerberosAutoLoginDisabled,
  setKerberosAutoLoginDisabled,
} from "src/services/session/login";

let server: MockIpaServer | undefined;

beforeEach(async () => {
  resetPreferencesForTests();
  await i18n.setLanguage("en");
  document.documentElement.classList.remove(DARK_THEME_CLASS);
});

afterEach(async () => {
  cleanup();
  server?.restore();
  server = undefined;
  setKerberosAutoLoginDisabled(false);
  vi.restoreAllMocks();
  await i18n.setLanguage("en");
});

const openMenu = () => fireEvent.click(screen.getByText("Administrator"));

describe("UserMenu", () => {
  it("shows the display name and all legacy user menu items", () => {
    renderWithProviders(<UserMenu />, { metadata: adminMetadata() });
    openMenu();
    for (const label of [
      "Profile",
      "Change password",
      "Customization",
      "About",
      "Log out",
    ]) {
      expect(screen.getByRole("menuitem", { name: label })).toBeInTheDocument();
    }
  });

  it("shows server and API version in About", () => {
    renderWithProviders(<UserMenu />, { metadata: adminMetadata() });
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "About" }));
    expect(screen.getByText("freeipa-ng")).toBeInTheDocument();
    expect(screen.getByText(/Swissmakers GmbH/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /GitHub/ })).toHaveAttribute(
      "href",
      "https://github.com/swissmakers/freeipa-ng"
    );
    expect(document.querySelector(".ipa-about .ipa-brand img")).toHaveAttribute(
      "src",
      expect.stringContaining("product-name.png")
    );
    expect(
      document.querySelector("[data-cy='about-modal-server-version']")
    ).toHaveTextContent("4.13.4");
    expect(
      document.querySelector("[data-cy='about-modal-api-version']")
    ).toHaveTextContent("2.257");
  });

  it("saves the page size, language and theme in Customization", async () => {
    const { store } = renderWithProviders(<UserMenu />, {
      metadata: adminMetadata(),
    });
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "Customization" }));
    const size = screen.getByLabelText(/Table page size/);
    fireEvent.change(size, { target: { value: "0" } });
    expect(screen.getByText(/Enter a whole number/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(size, { target: { value: "25" } });
    fireEvent.change(screen.getByLabelText("Language"), {
      target: { value: "de" },
    });
    fireEvent.change(screen.getByLabelText("Theme"), {
      target: { value: "dark" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(i18n.language).toBe("de"));
    expect(getPreferences()).toMatchObject({
      tablePageSize: 25,
      language: "de",
      theme: "dark",
    });
    expect(document.documentElement).toHaveClass(DARK_THEME_CLASS);
    expect(store.getState().alerts.map((a) => a.name)).toContain(
      "customization-saved"
    );
  });

  it("disables Change password for AD users", () => {
    renderWithProviders(<UserMenu />, { metadata: adUserMetadata() });
    fireEvent.click(screen.getByText("aduser@ad.test"));
    expect(
      screen.getByRole("menuitem", { name: /Change password/ })
    ).toBeDisabled();
  });

  it("logs out without silent Kerberos re-login", async () => {
    server = mockIpaServer({
      handlers: { session_logout: () => ({ result: null }) },
    });
    const { store } = renderWithProviders(<UserMenu />, {
      metadata: adminMetadata(),
    });
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "Log out" }));
    await waitFor(() => expect(store.getState().global.loggedInUser).toBe(""));
    expect(server.callsOf("session_logout")).toHaveLength(1);
    expect(isKerberosAutoLoginDisabled()).toBe(true);
  });
});

describe("ThemeToggle", () => {
  it("switches between light and dark and persists the choice", () => {
    renderWithProviders(<ThemeToggle />);
    fireEvent.click(
      screen.getByRole("button", { name: "Switch to dark theme" })
    );
    expect(document.documentElement).toHaveClass(DARK_THEME_CLASS);
    expect(getPreferences().theme).toBe("dark");
    fireEvent.click(
      screen.getByRole("button", { name: "Switch to light theme" })
    );
    expect(document.documentElement).not.toHaveClass(DARK_THEME_CLASS);
    expect(getPreferences().theme).toBe("light");
  });

  describe("password expiry notice", () => {
    /** Generalized time `days` (and a half) from now. */
    const inDays = (days: number) =>
      new Date(Date.now() + (days + 0.5) * 86400000)
        .toISOString()
        .replace(/[-:T]/g, "")
        .replace(/\.\d+Z$/, "Z");

    const metadataExpiringIn = (days: number) => {
      const metadata = adminMetadata();
      return {
        ...metadata,
        ipaServerConfiguration: {
          ...metadata.ipaServerConfiguration,
          ipapwdexpadvnotify: ["4"],
        },
        identity: metadata.identity && {
          ...metadata.identity,
          passwordExpiration: inDays(days),
        },
      };
    };

    it("shows the notice within the notification period", () => {
      renderWithProviders(<UserMenu />, { metadata: metadataExpiringIn(3) });
      const notice = screen.getByText("Your password expires in 3 days.");
      fireEvent.click(notice);
      expect(
        screen.getByRole("dialog", { name: /Reset password|Change password/ })
      ).toBeInTheDocument();
    });

    it("does not show it earlier", () => {
      renderWithProviders(<UserMenu />, { metadata: metadataExpiringIn(10) });
      expect(
        screen.queryByText(/Your password expires/)
      ).not.toBeInTheDocument();
    });
  });
});
