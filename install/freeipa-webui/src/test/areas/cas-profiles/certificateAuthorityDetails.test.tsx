import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import CertificateAuthorityTabs, {
  CaSection,
} from "src/pages/CertificateAuthorities/CertificateAuthorityTabs";
import {
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  byCy,
  caEntry,
  findByCy,
  captureDownloads,
  LocationDisplay,
  readBlob,
} from "./helpers";
import { IPA_CA_CERT, TEST_CERT } from "./fixtures";

let server: MockIpaServer;
let downloads: ReturnType<typeof captureDownloads> | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  downloads?.restore();
  downloads = undefined;
});

const subShow = (extra: Record<string, unknown> = {}) =>
  caEntry("sub", {
    ipacarandomserialnumberversion: ["3"],
    certificate: TEST_CERT,
    certificate_chain: [{ __base64__: TEST_CERT }, { __base64__: IPA_CA_CERT }],
    attributelevelrights: { description: "rscwo", cn: "rscwo" },
    ...extra,
  });

const render = (route: string) =>
  renderWithProviders(
    <>
      <Routes>
        <Route path="/certificate-authorities/:cn">
          <Route
            path=""
            element={<CertificateAuthorityTabs section="settings" />}
          />
          <Route
            path="certificate"
            element={
              <CertificateAuthorityTabs section={"certificate" as CaSection} />
            }
          />
        </Route>
        <Route path="/certificate-authorities" element={<div>list</div>} />
      </Routes>
      <LocationDisplay />
    </>,
    { route, metadata: adminMetadata() }
  );

describe("Certificate authority details", () => {
  it("shows the settings with --all --rights and saves the description", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) => showOutput(subShow(), cn as string),
        ca_mod: ([cn], options) =>
          showOutput(
            caEntry(cn as string, { description: [options.description] }),
            cn as string
          ),
      },
    });
    render("/certificate-authorities/sub");

    const description = await findByCy(
      "certificate-authorities-tab-settings-textbox-description"
    );
    expect(description).toHaveValue("sub description");
    expect(
      byCy("certificate-authorities-tab-settings-textbox-ipacasubjectdn")
    ).toHaveValue("CN=sub,O=IPA.TEST");
    expect(
      byCy("certificate-authorities-tab-settings-textbox-ipacaid")
    ).toHaveValue("sub-id");
    expect(
      byCy(
        "certificate-authorities-tab-settings-textbox-ipacarandomserialnumberversion"
      )
    ).toHaveValue("3");
    expect(server.callsOf("ca_show")[0].options).toMatchObject({
      all: true,
      rights: true,
    });

    const save = byCy("certificate-authorities-tab-settings-button-save");
    expect(save).toBeDisabled();
    await user.clear(description);
    await user.type(description, "New text");
    expect(save).toBeEnabled();
    await user.click(save);

    expect(
      await screen.findByText('Certificate authority "sub" saved')
    ).toBeInTheDocument();
    expect(server.callsOf("ca_mod")[0].options).toMatchObject({
      description: "New text",
    });
    expect(server.callsOf("ca_mod")[0].options.rename).toBeUndefined();
    // the CA is reloaded after the change
    await waitFor(() => expect(server.callsOf("ca_show")).toHaveLength(2));
  });

  it("reverts unsaved changes", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: { ca_show: ([cn]) => showOutput(subShow(), cn as string) },
    });
    render("/certificate-authorities/sub");
    const description = await findByCy(
      "certificate-authorities-tab-settings-textbox-description"
    );
    await user.type(description, " changed");
    await user.click(
      byCy("certificate-authorities-tab-settings-button-revert")
    );
    expect(description).toHaveValue("sub description");
    expect(
      byCy("certificate-authorities-tab-settings-button-save")
    ).toBeDisabled();
  });

  it("shows a save error of the server", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) => showOutput(subShow(), cn as string),
        ca_mod: () => rpcError(2100, "ACIError", "Insufficient access"),
      },
    });
    render("/certificate-authorities/sub");
    await user.type(
      await findByCy(
        "certificate-authorities-tab-settings-textbox-description"
      ),
      "x"
    );
    await user.click(byCy("certificate-authorities-tab-settings-button-save"));
    const alert = await findByCy("certificate-authorities-tab-settings-error");
    expect(alert).toHaveTextContent("Cannot save the certificate authority");
    expect(alert).toHaveTextContent("Insufficient access");
  });

  it("protects the IPA CA: no disable, rename or delete", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) =>
          showOutput(
            caEntry("ipa", { certificate: IPA_CA_CERT }),
            cn as string
          ),
      },
    });
    render("/certificate-authorities/ipa");
    expect(
      await screen.findByText(
        "This is the IPA CA. It cannot be renamed, disabled or deleted."
      )
    ).toBeInTheDocument();
    await user.click(byCy("certificate-authorities-tab-settings-kebab"));
    for (const item of ["disable", "rename", "delete"]) {
      expect(
        byCy(
          `certificate-authorities-tab-settings-kebab-${item}`
        ).querySelector("button")
      ).toBeDisabled();
    }
    expect(
      byCy("certificate-authorities-tab-settings-kebab-enable").querySelector(
        "button"
      )
    ).toBeEnabled();
  });

  it("renames a CA and opens the renamed CA", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) => showOutput(subShow({ cn: [cn] }), cn as string),
        ca_mod: ([cn], options) =>
          showOutput(caEntry(options.rename as string), cn as string),
      },
    });
    render("/certificate-authorities/sub");
    await findByCy("certificate-authorities-tab-settings-textbox-description");
    await user.click(byCy("certificate-authorities-tab-settings-kebab"));
    await user.click(
      byCy("certificate-authorities-tab-settings-kebab-rename").querySelector(
        "button"
      ) as HTMLElement
    );
    const name = await findByCy("modal-textbox-new-name");
    expect(name).toHaveValue("sub");
    await user.clear(name);
    await user.type(name, "sub_renamed");
    await user.click(byCy("modal-button-rename"));

    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent(
        "/certificate-authorities/sub_renamed"
      )
    );
    expect(server.callsOf("ca_mod")[0]).toMatchObject({
      args: ["sub"],
      options: { rename: "sub_renamed" },
    });
    expect(
      await screen.findByText(
        'Certificate authority "sub" renamed to "sub_renamed"'
      )
    ).toBeInTheDocument();
  });

  it("deletes the CA from its page and goes back to the list", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) => showOutput(subShow(), cn as string),
        ca_disable: ([cn]) => ({ result: true, value: cn }),
        ca_del: ([cn]) => ({ result: { failed: [] }, value: [cn] }),
      },
    });
    render("/certificate-authorities/sub");
    await findByCy("certificate-authorities-tab-settings-textbox-description");
    await user.click(byCy("certificate-authorities-tab-settings-kebab"));
    await user.click(
      byCy("certificate-authorities-tab-settings-kebab-delete").querySelector(
        "button"
      ) as HTMLElement
    );
    await findByCy("delete-cas-modal");
    await user.click(byCy("modal-button-delete"));
    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent(
        /^\/certificate-authorities$/
      )
    );
  });

  it("shows the certificate and the chain and downloads them as PEM", async () => {
    const user = userEvent.setup();
    downloads = captureDownloads();
    server = mockIpaServer({
      handlers: { ca_show: ([cn]) => showOutput(subShow(), cn as string) },
    });
    render("/certificate-authorities/sub/certificate");

    expect(
      await findByCy(
        "certificate-authorities-tab-certificate-certificate-subject"
      )
    ).toHaveTextContent("CN=Sub CA+UID=sub1,O=Zürich Labs,DC=ipa,DC=test");
    expect(
      byCy("certificate-authorities-tab-certificate-certificate-serial")
    ).toHaveTextContent("AB:CD:EF");
    expect(
      byCy("certificate-authorities-tab-certificate-chain-count")
    ).toHaveTextContent("2 certificates");
    expect(
      byCy("certificate-authorities-tab-certificate-chain-1-subject")
    ).toHaveTextContent("CN=Certificate Authority,O=IPA.TEST");
    expect(
      await findByCy(
        "certificate-authorities-tab-certificate-certificate-fingerprint"
      )
    ).toHaveTextContent("5F:20:C6:EF");

    await user.click(
      byCy("certificate-authorities-tab-certificate-button-download-chain")
    );
    expect(downloads.files.map((f) => f.name)).toEqual(["sub-chain.pem"]);
    const chain = await readBlob(downloads.files[0].blob);
    expect(chain.match(/-----BEGIN CERTIFICATE-----/g)).toHaveLength(2);

    await user.click(
      byCy(
        "certificate-authorities-tab-certificate-button-download-certificate"
      )
    );
    expect(downloads.files[1].name).toBe("sub.pem");
    const pem = await readBlob(downloads.files[1].blob);
    expect(pem.startsWith("-----BEGIN CERTIFICATE-----\n")).toBe(true);
    expect(pem.replace(/-----[A-Z ]+-----|\n/g, "")).toBe(TEST_CERT);
  });

  it("shows the server's message when the certificate is not available yet", async () => {
    server = mockIpaServer({
      handlers: {
        ca_show: ([cn]) => ({
          ...showOutput(caEntry("sub"), cn as string),
          messages: [
            {
              type: "warning",
              name: "LightweightCACertificateNotAvailable",
              code: 13013,
              message:
                "The certificate for sub is not available on this server.",
            },
          ],
        }),
      },
    });
    render("/certificate-authorities/sub/certificate");
    expect(
      await findByCy("certificate-authorities-tab-certificate-message")
    ).toHaveTextContent("The certificate for sub is not available");
    expect(
      screen.getByText(
        "The certificate of this CA is not available yet. Try again later."
      )
    ).toBeInTheDocument();
    expect(
      byCy(
        "certificate-authorities-tab-certificate-button-download-certificate"
      )
    ).toBeDisabled();
  });

  it("shows 'not found' for a CA that does not exist", async () => {
    server = mockIpaServer({
      handlers: {
        ca_show: () => rpcError(4001, "NotFound", "nope: CA not found"),
      },
    });
    render("/certificate-authorities/nope");
    expect(await findByCy("not-found-page")).toHaveTextContent(
      '"nope" does not exist or was deleted.'
    );
  });
});
