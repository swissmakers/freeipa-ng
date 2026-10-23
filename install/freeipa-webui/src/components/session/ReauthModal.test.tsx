import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  screen,
  waitFor,
} from "@testing-library/react";
import ReauthModal from "./ReauthModal";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { mockIpaServer, MockIpaServer } from "src/test/rpcMock";
import { reauthRequested } from "src/store/Global/session-slice";
import { waitForInteractiveReauth } from "src/services/session/sessionState";

let server: MockIpaServer;

beforeEach(() => {
  server = mockIpaServer({
    passwordLogin: (user, password) =>
      user === "admin" && password === "Secret123"
        ? { ok: true }
        : { ok: false, reason: "invalid-password" },
  });
});

afterEach(() => {
  cleanup();
  server.restore();
  vi.restoreAllMocks();
});

const openDialog = (store: ReturnType<typeof renderWithProviders>["store"]) => {
  let waiting: Promise<boolean> = Promise.resolve(false);
  act(() => {
    waiting = waitForInteractiveReauth();
    store.dispatch(reauthRequested());
  });
  return waiting;
};

describe("ReauthModal", () => {
  it("is hidden while no request waits for a login", () => {
    const { store } = renderWithProviders(<ReauthModal />, {
      metadata: adminMetadata(),
    });
    act(() => {
      store.dispatch(reauthRequested());
    });
    expect(screen.queryByText("Session expired")).not.toBeInTheDocument();
  });

  it("logs in again and releases the waiting requests", async () => {
    const { store } = renderWithProviders(<ReauthModal />, {
      metadata: adminMetadata(),
    });
    const waiting = openDialog(store);
    expect(await screen.findByText("Session expired")).toBeInTheDocument();
    // user name pre-filled
    expect(screen.getByLabelText(/Username/)).toHaveValue("admin");

    fireEvent.change(screen.getByLabelText(/Password/), {
      target: { value: "wrong" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(
      await screen.findByText(
        "The username or password you entered is incorrect."
      )
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Password/), {
      target: { value: "Secret123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    await expect(waiting).resolves.toBe(true);
    await waitFor(() =>
      expect(store.getState().session.reauthRequired).toBe(false)
    );
    expect(
      server.requests.filter((r) => r.url === "/ipa/session/login_password")
    ).toHaveLength(2);
  });

  it("logs out on cancel", async () => {
    const { store } = renderWithProviders(<ReauthModal />, {
      metadata: adminMetadata(),
    });
    const waiting = openDialog(store);
    fireEvent.click(await screen.findByRole("button", { name: "Log out" }));
    await expect(waiting).resolves.toBe(false);
    expect(store.getState().global.loggedInUser).toBe("");
  });
});
