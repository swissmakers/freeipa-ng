import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  screen,
  waitFor,
} from "@testing-library/react";
import { useLocation } from "react-router";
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
        : password === "Expired123"
          ? { ok: false, reason: "password-expired" }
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

  it("offers the reset page when the password expired", async () => {
    const Where = () => {
      const location = useLocation();
      return (
        <div data-testid="where">
          {location.pathname + " " + JSON.stringify(location.state)}
        </div>
      );
    };
    const { store } = renderWithProviders(
      <>
        <ReauthModal />
        <Where />
      </>,
      { metadata: adminMetadata(), route: "/hosts" }
    );
    const waiting = openDialog(store);
    await screen.findByText("Session expired");
    expect(
      screen.queryByRole("button", { name: "Set new password" })
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Password/), {
      target: { value: "Expired123" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Set new password" })
    );

    await expect(waiting).resolves.toBe(false);
    expect(store.getState().global.loggedInUser).toBe("");
    expect(screen.getByTestId("where")).toHaveTextContent(
      '/reset-password/admin {"username":"admin","expired":true}'
    );
  });
});
