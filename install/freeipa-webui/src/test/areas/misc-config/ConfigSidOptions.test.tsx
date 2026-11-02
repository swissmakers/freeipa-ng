import React from "react";
import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, screen } from "@testing-library/react";
import { mockIpaServer, rpcError, showOutput } from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import ConfigSidOptions from "src/pages/Configuration/ConfigSidOptions";

afterEach(cleanup);
it("submits the SID operation with optional NetBIOS name and backfill", async () => {
  const server = mockIpaServer({
    handlers: { config_mod: () => showOutput({}) },
  });
  try {
    renderWithProviders(<ConfigSidOptions />);
    fireEvent.change(screen.getByLabelText("NetBIOS domain name (optional)"), {
      target: { value: "REVIEW" },
    });
    fireEvent.click(
      screen.getByLabelText("Assign SIDs to existing users and groups")
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Enable SID generation" })
    );
    expect(
      await screen.findByText("SID configuration requested")
    ).toBeInTheDocument();
    expect(server.callsOf("config_mod")[0].options).toMatchObject({
      enable_sid: true,
      add_sids: true,
      netbios_name: "REVIEW",
    });
  } finally {
    server.restore();
  }
});
it("shows permission failures instead of reporting success", async () => {
  const server = mockIpaServer({
    handlers: { config_mod: () => rpcError(2100, "ACIError", "denied") },
  });
  try {
    renderWithProviders(<ConfigSidOptions />);
    fireEvent.click(
      screen.getByRole("button", { name: "Enable SID generation" })
    );
    expect(
      await screen.findByText("SID configuration failed")
    ).toBeInTheDocument();
    expect(screen.queryByText("SID configuration requested")).toBeNull();
    expect(server.callsOf("config_mod")[0].options).not.toHaveProperty(
      "netbios_name"
    );
  } finally {
    server.restore();
  }
});
