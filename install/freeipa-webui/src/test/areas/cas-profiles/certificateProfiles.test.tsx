import React from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import CertificateProfiles from "src/pages/CertificateProfiles/CertificateProfiles";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { resetPreferencesForTests } from "src/preferences/preferences";
import { byCy, findByCy, profileEntry } from "./helpers";
import { PROFILE_CONFIG } from "./fixtures";

let server: MockIpaServer;

beforeEach(() => resetPreferencesForTests());

afterEach(() => {
  cleanup();
  server?.restore();
});

const render = (route = "/certificate-profiles") =>
  renderWithProviders(<CertificateProfiles />, {
    route,
    metadata: adminMetadata(),
  });

const findHandler = () =>
  findOutput([
    profileEntry("caIPAserviceCert", true),
    profileEntry("KDCs_PKINIT_Certs", false),
  ]);

const openImport = async (user: ReturnType<typeof userEvent.setup>) => {
  await screen.findByRole("link", { name: "caIPAserviceCert" });
  await user.click(byCy("certificate-profiles-button-import"));
  return findByCy("import-certificate-profile-modal");
};

describe("Certificate profiles list", () => {
  it("lists the profiles with ID, description and store flag", async () => {
    server = mockIpaServer({ handlers: { certprofile_find: findHandler } });
    render();
    expect(
      await screen.findByRole("link", { name: "caIPAserviceCert" })
    ).toHaveAttribute("href", "/certificate-profiles/caIPAserviceCert");
    expect(
      byCy("table-row-caIPAserviceCert-ipacertprofilestoreissued")
    ).toHaveTextContent("Yes");
    expect(
      byCy("table-row-KDCs_PKINIT_Certs-ipacertprofilestoreissued")
    ).toHaveTextContent("No");
    expect(
      screen.getByRole("columnheader", { name: "Store issued certificates" })
    ).toBeInTheDocument();
    const call = server.callsOf("certprofile_find")[0];
    expect(call.options.sizelimit).toBe(0);
    expect(call.options.all).toBeUndefined();
  });

  it("imports a profile from an uploaded file", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_find: findHandler,
        certprofile_import: ([cn], options) =>
          showOutput(
            profileEntry(
              cn as string,
              options.ipacertprofilestoreissued as boolean
            ),
            cn as string
          ),
      },
    });
    render();
    const modal = await openImport(user);

    const content = PROFILE_CONFIG.replace(
      "profileId=caIPAserviceCert",
      "profileId=myProfile"
    );
    const input = modal.querySelector<HTMLInputElement>('input[type="file"]');
    expect(input).not.toBeNull();
    await user.upload(
      input as HTMLInputElement,
      new File([content], "myProfile.cfg", { type: "text/plain" })
    );
    await waitFor(() =>
      expect(byCy("modal-textbox-profile-config")).toHaveValue(content)
    );
    expect(within(modal).getByDisplayValue("myProfile.cfg")).toBeVisible();

    await user.type(byCy("modal-textbox-profile-id"), "myProfile");
    await user.type(byCy("modal-textbox-description"), "My profile");
    await user.click(byCy("modal-checkbox-store-issued"));
    await user.click(byCy("modal-button-import"));

    expect(
      await screen.findByText('Certificate profile "myProfile" imported')
    ).toBeInTheDocument();
    const call = server.callsOf("certprofile_import")[0];
    expect(call.args).toEqual(["myProfile"]);
    expect(call.options).toMatchObject({
      description: "My profile",
      file: content,
      ipacertprofilestoreissued: false,
    });
    await waitFor(() =>
      expect(server.callsOf("certprofile_find")).toHaveLength(2)
    );
  });

  it("checks the profile ID syntax before sending", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({ handlers: { certprofile_find: findHandler } });
    render();
    await openImport(user);
    await user.type(byCy("modal-textbox-profile-id"), "1 bad");
    await user.type(byCy("modal-textbox-description"), "x");
    await user.type(byCy("modal-textbox-profile-config"), "a=b");
    expect(byCy("modal-helper-profile-id-error")).toHaveTextContent(
      "Use only letters, digits and underscores"
    );
    expect(byCy("modal-button-import")).toBeDisabled();
  });

  it("shows the server's validation of the configuration at the editor", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_find: findHandler,
        certprofile_import: () =>
          rpcError(
            3009,
            "ValidationError",
            "invalid 'file': Profile ID 'myProfile' does not match profile data 'caIPAserviceCert'",
            {
              name: "file",
              error:
                "Profile ID 'myProfile' does not match profile data 'caIPAserviceCert'",
            }
          ),
      },
    });
    render();
    await openImport(user);
    await user.type(byCy("modal-textbox-profile-id"), "myProfile");
    await user.type(byCy("modal-textbox-description"), "x");
    await user.type(
      byCy("modal-textbox-profile-config"),
      "profileId=caIPAserviceCert"
    );
    await user.click(byCy("modal-button-import"));

    expect(
      await findByCy("modal-helper-profile-config-error")
    ).toHaveTextContent("does not match profile data 'caIPAserviceCert'");
    expect(byCy("modal-textbox-profile-config")).toHaveAttribute(
      "aria-invalid",
      "true"
    );
    // still open to fix the configuration
    expect(byCy("import-certificate-profile-modal")).toBeInTheDocument();
    // editing clears the server's verdict
    await user.type(byCy("modal-textbox-profile-config"), "x");
    expect(
      document.querySelector('[data-cy="modal-helper-profile-config-error"]')
    ).toBeNull();
  });

  it("shows other import errors above the form", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_find: findHandler,
        certprofile_import: () =>
          rpcError(
            4301,
            "CertificateOperationError",
            "Certificate operation cannot be completed: 500 Server Error"
          ),
      },
    });
    render();
    await openImport(user);
    await user.type(byCy("modal-textbox-profile-id"), "p1");
    await user.type(byCy("modal-textbox-description"), "x");
    await user.type(byCy("modal-textbox-profile-config"), "classId=bogus");
    await user.click(byCy("modal-button-import"));
    expect(
      await findByCy("import-certificate-profile-modal-error")
    ).toHaveTextContent("500 Server Error");
  });

  it("reports profiles the server refuses to delete", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_find: findHandler,
        certprofile_del: ([cn]) =>
          cn === "caIPAserviceCert"
            ? rpcError(
                3009,
                "ValidationError",
                "invalid 'profile_id': Predefined profile 'caIPAserviceCert' cannot be deleted"
              )
            : { result: { failed: [] }, value: [cn] },
      },
    });
    render();
    await user.click(
      await screen.findByRole("checkbox", { name: "Select caIPAserviceCert" })
    );
    await user.click(
      screen.getByRole("checkbox", { name: "Select KDCs_PKINIT_Certs" })
    );
    await user.click(byCy("certificate-profiles-button-delete"));
    await findByCy("delete-certificate-profiles-modal");
    expect(
      screen.getByText("Delete these 2 certificate profiles?")
    ).toBeInTheDocument();
    await user.click(byCy("modal-button-delete"));

    expect(
      await screen.findByText("Certificate profile deleted")
    ).toBeInTheDocument();
    const error = await findByCy("delete-certificate-profiles-modal-error");
    expect(error).toHaveTextContent(
      "Predefined profile 'caIPAserviceCert' cannot be deleted"
    );
    // only the profile that failed is still listed
    const list = byCy("delete-certificate-profiles-modal-list");
    expect(list).toHaveTextContent("caIPAserviceCert");
    expect(list).not.toHaveTextContent("KDCs_PKINIT_Certs");
    const batch = server.callsOf("batch")[0];
    expect((batch.args as { method: string }[]).map((c) => c.method)).toEqual([
      "certprofile_del",
      "certprofile_del",
    ]);
  });
});
