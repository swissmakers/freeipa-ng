import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { i18n } from "src/i18n";
import CertificateDetails from "src/pages/Certificates/CertificateDetails";
import { CA_CERT, SERVER_CERT } from "./fixtures";

const SERIAL = "145016933769623767362976863991069527297";

let server: MockIpaServer;
let revoked: number | undefined;

const certShow = () =>
  showOutput(
    {
      certificate: SERVER_CERT,
      serial_number: SERIAL,
      serial_number_hex: "0x6D193EDA55873B8B74384F2B7959CD01",
      subject: "CN=webui1.ipa.test,O=IPA.TEST",
      issuer: "CN=Certificate Authority,O=IPA.TEST",
      valid_not_before: "Fri Oct 23 00:50:16 2026 UTC",
      valid_not_after: "Thu Oct 12 00:50:16 2028 UTC",
      sha1_fingerprint:
        "cb:2f:3b:d3:9a:66:5f:78:20:d1:45:08:88:9b:23:4c:ea:1c:48:4b",
      sha256_fingerprint:
        "45:37:13:6d:a6:bf:c6:63:a8:4f:f4:d6:1e:2d:26:b3:8c:57:a0:ba:db:ce:d9:55:69:58:40:43:12:f8:e8:c5",
      // IPA encodes DNS names as objects when the request has a version
      san_dnsname: [{ __dns_name__: "webui1.ipa.test" }],
      san_ipaddress: ["10.89.150.20"],
      revoked: revoked !== undefined,
      ...(revoked !== undefined ? { revocation_reason: revoked } : {}),
      owner_service: ["HTTP/webui1.ipa.test@IPA.TEST"],
      owner_host: ["webui1.ipa.test"],
      cacn: "ipa",
      certificate_chain: [{ __base64__: SERVER_CERT }, { __base64__: CA_CERT }],
    },
    SERIAL
  );

const handlers = (overrides: Record<string, () => unknown> = {}) => ({
  cert_show: certShow,
  ca_find: () => findOutput([{ cn: ["ipa"] }, { cn: ["sub"] }]),
  ...overrides,
});

const renderDetails = (route = `/certificates/${SERIAL}?cacn=ipa`) =>
  renderWithProviders(
    <Routes>
      <Route path="/certificates/:serial" element={<CertificateDetails />} />
    </Routes>,
    { route, metadata: adminMetadata() }
  );

/** jsdom's Blob has no text()/arrayBuffer() */
const readBlob = <T extends string | ArrayBuffer>(
  blob: Blob,
  as: "text" | "buffer"
) =>
  new Promise<T>((resolve) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as T);
    if (as === "text") reader.readAsText(blob);
    else reader.readAsArrayBuffer(blob);
  });

const value = (dataCy: string) =>
  document.querySelector(`[data-cy='${dataCy}']`)?.textContent;

beforeEach(async () => {
  revoked = undefined;
  await i18n.setLanguage("en");
});

afterEach(() => {
  cleanup();
  server.restore();
  vi.restoreAllMocks();
});

describe("Certificate details", { timeout: 20000 }, () => {
  it("shows all fields of cert_show --all --chain", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderDetails();

    expect(
      await screen.findByText("CN=webui1.ipa.test,O=IPA.TEST", {
        selector:
          "[data-cy='certificate-details-subject'] *, [data-cy='certificate-details-subject']",
      })
    ).toBeInTheDocument();
    expect(server.callsOf("cert_show")[0]).toMatchObject({
      args: [SERIAL],
      options: { all: true, chain: true, cacn: "ipa" },
    });

    expect(value("certificate-details-serial-number")).toBe(SERIAL);
    expect(value("certificate-details-serial-number-hex")).toBe(
      "0x6D193EDA55873B8B74384F2B7959CD01"
    );
    expect(value("certificate-details-cacn")).toBe("ipa");
    expect(value("certificate-details-issuer")).toBe(
      "CN=Certificate Authority,O=IPA.TEST"
    );
    expect(value("certificate-details-valid-not-before")).toMatch(
      /Oct 23, 2026.*00:50 UTC/
    );
    expect(value("certificate-details-valid-not-after")).toMatch(
      /Oct 12, 2028.*00:50 UTC/
    );
    expect(value("certificate-details-sha1-fingerprint")).toContain("cb:2f:3b");
    expect(value("certificate-details-sha256-fingerprint")).toContain(
      "45:37:13"
    );
    expect(value("certificate-details-status")).toBe("Valid");
    expect(
      document.querySelector(
        "[data-cy='certificate-details-revocation-reason']"
      )
    ).toBeNull();
    expect(value("certificate-details-san-dnsname")).toBe("webui1.ipa.test");
    expect(value("certificate-details-san-ipaddress")).toBe("10.89.150.20");

    // owners link to their pages (services expect a double encoded id)
    expect(
      screen.getByRole("link", { name: "HTTP/webui1.ipa.test@IPA.TEST" })
    ).toHaveAttribute(
      "href",
      "/services/HTTP%252Fwebui1.ipa.test%2540IPA.TEST"
    );
    expect(
      screen.getByRole("link", { name: "webui1.ipa.test" })
    ).toHaveAttribute("href", "/hosts/webui1.ipa.test");

    // chain read from the DER data
    const chain = screen.getByRole("grid", { name: "Certificate chain" });
    const rows = within(chain).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText("This certificate")).toBeInTheDocument();
    expect(
      within(rows[1]).getAllByText("CN=Certificate Authority,O=IPA.TEST")
    ).toHaveLength(2);
    expect(within(rows[1]).getByText(/2046/)).toBeInTheDocument();

    // PEM
    expect(value("certificate-details-pem")).toMatch(
      /^-----BEGIN CERTIFICATE-----\nMIIEDDCC[\s\S]*-----END CERTIFICATE-----$/
    );

    // legacy action states: revoke enabled, remove hold only for "hold"
    expect(screen.getByRole("button", { name: "Revoke" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Remove hold" })).toBeDisabled();

    // breadcrumb back to the list
    expect(screen.getByRole("link", { name: "Certificates" })).toHaveAttribute(
      "href",
      "/certificates"
    );
  });

  it("revokes with a reason and removes the hold again", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_revoke: () => {
          revoked = 6;
          return { result: { revoked: true } };
        },
        cert_remove_hold: () => {
          revoked = undefined;
          return { result: { unrevoked: true } };
        },
      }),
    });
    const { store } = renderDetails();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));

    const dialog = await screen.findByRole("dialog", {
      name: "Revoke certificate",
    });
    const caSelect = within(dialog).getByLabelText("CA");
    expect(caSelect).toHaveValue("ipa");
    fireEvent.change(within(dialog).getByLabelText("Revocation reason"), {
      target: { value: "6" },
    });
    expect(
      within(dialog).getByText(/can be reactivated with "Remove hold"/)
    ).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));

    await waitFor(() => expect(server.callsOf("cert_revoke")).toHaveLength(1));
    expect(server.callsOf("cert_revoke")[0]).toMatchObject({
      args: [SERIAL],
      options: { revocation_reason: 6, cacn: "ipa" },
    });
    // the certificate is read again (tag invalidation)
    await waitFor(() =>
      expect(value("certificate-details-status")).toBe(
        "Revoked (Certificate hold)"
      )
    );
    expect(value("certificate-details-revocation-reason")).toBe(
      "Certificate hold"
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(store.getState().alerts.map((a) => a.name)).toContain(
      "certificate-revoked"
    );
    expect(screen.getByRole("button", { name: "Revoke" })).toBeDisabled();

    const removeHold = screen.getByRole("button", { name: "Remove hold" });
    expect(removeHold).toBeEnabled();
    fireEvent.click(removeHold);
    const confirm = await screen.findByRole("dialog", {
      name: "Remove certificate hold",
    });
    fireEvent.click(
      within(confirm).getByRole("button", { name: "Remove hold" })
    );
    await waitFor(() =>
      expect(server.callsOf("cert_remove_hold")).toHaveLength(1)
    );
    expect(server.callsOf("cert_remove_hold")[0]).toMatchObject({
      args: [SERIAL],
      options: { cacn: "ipa" },
    });
    await waitFor(() =>
      expect(value("certificate-details-status")).toBe("Valid")
    );
  });

  it("keeps the revoke dialog open with the server error", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_revoke: () =>
          rpcError(2100, "ACIError", "Insufficient access: revoke certificate"),
      }),
    });
    renderDetails();
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Revoke" }));
    expect(
      await within(dialog).findByText("The certificate cannot be revoked")
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText("Insufficient access: revoke certificate")
    ).toBeInTheDocument();
    expect(server.callsOf("cert_revoke")[0].options).toMatchObject({
      revocation_reason: 0,
      cacn: "ipa",
    });
  });

  it("downloads PEM, DER and the chain", async () => {
    server = mockIpaServer({ handlers: handlers() });
    const blobs: Blob[] = [];
    const names: string[] = [];
    URL.createObjectURL = vi.fn((blob: Blob) => {
      blobs.push(blob);
      return "blob:certificate";
    });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement
    ) {
      names.push(this.download);
    });
    renderDetails();
    const download = await screen.findByRole("button", { name: "Download" });

    fireEvent.click(download);
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Certificate (PEM)" })
    );
    fireEvent.click(download);
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Certificate (DER)" })
    );
    fireEvent.click(download);
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Certificate chain (PEM)" })
    );

    expect(names).toEqual([
      `certificate-${SERIAL}.pem`,
      `certificate-${SERIAL}.der`,
      `certificate-${SERIAL}-chain.pem`,
    ]);
    const pem = await readBlob<string>(blobs[0], "text");
    expect(pem.startsWith("-----BEGIN CERTIFICATE-----\nMIIEDDCC")).toBe(true);
    const der = new Uint8Array(await readBlob<ArrayBuffer>(blobs[1], "buffer"));
    expect(der[0]).toBe(0x30); // DER SEQUENCE
    expect(der.length).toBe(atob(SERVER_CERT).length);
    const chain = await readBlob<string>(blobs[2], "text");
    expect(chain.match(/BEGIN CERTIFICATE/g)).toHaveLength(2);
  });

  it("reports a certificate that does not exist", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_show: () =>
          rpcError(
            4001,
            "NotFound",
            "Certificate with serial number 1 not found"
          ),
      }),
    });
    renderDetails("/certificates/1");
    expect(
      await screen.findByText("Certificate not found")
    ).toBeInTheDocument();
    expect(
      screen.getByText("Certificate with serial number 1 not found")
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Back to the certificates" })
    ).toHaveAttribute("href", "/certificates");
    // without ?cacn= the server default CA is used
    expect(server.callsOf("cert_show")[0].options.cacn).toBeUndefined();
  });
});
