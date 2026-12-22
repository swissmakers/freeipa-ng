import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, screen } from "@testing-library/react";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
} from "src/test/rpcMock";
import IssueNewCertificate from "./IssueNewCertificate";

let server: MockIpaServer;
afterEach(() => {
  cleanup();
  server?.restore();
});

function renderDialog(
  result: ReturnType<typeof findOutput> | ReturnType<typeof rpcError>
) {
  server = mockIpaServer({
    handlers: {
      ca_find: () => result,
      certprofile_find: () => findOutput([]),
    },
  });
  renderWithProviders(
    <IssueNewCertificate
      isOpen
      onClose={vi.fn()}
      onRefresh={vi.fn()}
      id="test"
      principal="test"
      showPrincipalFields={false}
    />,
    { metadata: adminMetadata() }
  );
}

describe("issuing a certificate", () => {
  it.each([
    [findOutput([]), "No certificate authority matches the search."],
    [
      rpcError(2100, "ACIError", "Access denied"),
      "Cannot load the certificate authorities",
    ],
  ] as const)(
    "keeps submission disabled without an available authority (%s)",
    async (result, message) => {
      renderDialog(result);
      expect(await screen.findByText(message)).toBeInTheDocument();
      fireEvent.change(screen.getByLabelText("Text area for certificate"), {
        target: { value: "example" },
      });
      expect(screen.getByRole("button", { name: "Issue" })).toBeDisabled();
      expect(server.callsOf("cert_request")).toHaveLength(0);
    }
  );

  it("selects the first available authority once it loads", async () => {
    renderDialog(findOutput([{ cn: ["ipa"] }]));
    expect(await screen.findByText("ipa")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Text area for certificate"), {
      target: { value: "example" },
    });
    expect(screen.getByRole("button", { name: "Issue" })).toBeEnabled();
  });
});
