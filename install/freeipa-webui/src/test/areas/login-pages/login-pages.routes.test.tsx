/**
 * Unit tests of the "login-pages" area live in this folder.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup } from "@testing-library/react";
import ResetPasswordPage from "src/pages/Login/ResetPasswordPage";
import { renderWithProviders } from "src/test/render";
import { AREA_ROUTE_MODULES } from "src/navigation/routes";

afterEach(() => cleanup());

describe("login-pages routes", () => {
  it("registers the pages outside the layout", () => {
    const module = AREA_ROUTE_MODULES.find((m) => m.area === "login-pages")!;
    expect(module.anonymousRoutes?.map((r) => r.path)).toEqual([
      "login",
      "reset-password",
    ]);
    expect(module.publicRoutes?.map((r) => r.path)).toEqual([
      "browser-config",
      "sync-otp",
      "migration",
      "unauthorized",
    ]);
  });
});

describe("ResetPasswordPage", () => {
  // webui-parity.md A.16 #6: crashed when opened directly (no navigation state)
  it("opens directly from a URL with the user name", () => {
    renderWithProviders(<ResetPasswordPage />, {
      route: "/reset-password/jdoe",
      path: "/reset-password/:uid",
    });
    expect(
      document.querySelector("[data-cy='reset-password-textbox-username']")
    ).toHaveValue("jdoe");
  });

  it("opens without user name and lets the user type it", () => {
    renderWithProviders(<ResetPasswordPage />, {
      route: "/reset-password",
      path: "/reset-password",
    });
    const username = document.querySelector(
      "[data-cy='reset-password-textbox-username']"
    ) as HTMLInputElement;
    expect(username).toHaveValue("");
    expect(username).not.toHaveAttribute("readonly");
    expect(
      document.querySelector("[data-cy='reset-password-button-reset']")
    ).toBeDisabled();
  });
});
