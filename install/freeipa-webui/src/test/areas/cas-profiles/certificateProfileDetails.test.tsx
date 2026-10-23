import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import CertificateProfileTabs from "src/pages/CertificateProfiles/CertificateProfileTabs";
import {
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import {
  byCy,
  captureDownloads,
  findByCy,
  LocationDisplay,
  profileEntry,
  readBlob,
} from "./helpers";
import { asBytes, PROFILE_CONFIG } from "./fixtures";

let server: MockIpaServer;
let downloads: ReturnType<typeof captureDownloads> | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  downloads?.restore();
  downloads = undefined;
});

const render = (route: string) =>
  renderWithProviders(
    <>
      <Routes>
        <Route path="/certificate-profiles/:cn">
          <Route
            path=""
            element={<CertificateProfileTabs section="settings" />}
          />
          <Route
            path="configuration"
            element={<CertificateProfileTabs section="configuration" />}
          />
        </Route>
        <Route path="/certificate-profiles" element={<div>list</div>} />
      </Routes>
      <LocationDisplay />
    </>,
    { route, metadata: adminMetadata() }
  );

/** certprofile_show: entry, plus the configuration when `out` is given. */
const showHandler =
  (config: () => string = () => PROFILE_CONFIG) =>
  (args: unknown[], options: Record<string, unknown>) => {
    const cn = args[0] as string;
    const entry = profileEntry(cn, true, {
      attributelevelrights: {
        description: "rscwo",
        ipacertprofilestoreissued: "rscwo",
      },
    });
    return showOutput(
      options.out !== undefined
        ? { ...entry, config: asBytes(config()) }
        : entry,
      cn
    );
  };

describe("Certificate profile details", () => {
  it("saves only the changed settings", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_show: showHandler(),
        certprofile_mod: ([cn]) =>
          showOutput(profileEntry(cn as string), cn as string),
      },
    });
    render("/certificate-profiles/myProfile");

    const store = await findByCy(
      "certificate-profiles-tab-settings-checkbox-store-issued"
    );
    expect(store).toBeChecked();
    expect(
      byCy("certificate-profiles-tab-settings-textbox-description")
    ).toHaveValue("myProfile description");
    expect(server.callsOf("certprofile_show")[0].options).toMatchObject({
      all: true,
      rights: true,
    });
    // the settings tab does not load the configuration
    expect(
      server.callsOf("certprofile_show").some((c) => "out" in c.options)
    ).toBe(false);

    await user.click(store);
    await user.click(byCy("certificate-profiles-tab-settings-button-save"));
    expect(
      await screen.findByText('Certificate profile "myProfile" saved')
    ).toBeInTheDocument();
    const options = server.callsOf("certprofile_mod")[0].options;
    expect(options.ipacertprofilestoreissued).toBe(false);
    expect(options.description).toBeUndefined();
    expect(options.file).toBeUndefined();
  });

  it("requires a description", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: { certprofile_show: showHandler() },
    });
    render("/certificate-profiles/myProfile");
    await user.clear(
      await findByCy("certificate-profiles-tab-settings-textbox-description")
    );
    expect(
      byCy("certificate-profiles-tab-settings-button-save")
    ).toBeDisabled();
  });

  it("deletes the profile from its page", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_show: showHandler(),
        certprofile_del: ([cn]) => ({ result: { failed: [] }, value: [cn] }),
      },
    });
    render("/certificate-profiles/myProfile");
    await findByCy("certificate-profiles-tab-settings-textbox-description");
    await user.click(byCy("certificate-profiles-tab-settings-kebab"));
    await user.click(
      byCy("certificate-profiles-tab-settings-kebab-delete").querySelector(
        "button"
      ) as HTMLElement
    );
    await findByCy("delete-certificate-profiles-modal");
    await user.click(byCy("modal-button-delete"));
    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent(
        /^\/certificate-profiles$/
      )
    );
    expect(server.callsOf("certprofile_del")[0].args).toEqual(["myProfile"]);
  });

  it("shows the raw configuration (certprofile_show --out) and saves it with --file", async () => {
    const user = userEvent.setup();
    let stored = PROFILE_CONFIG;
    server = mockIpaServer({
      handlers: {
        certprofile_show: showHandler(() => stored),
        certprofile_mod: ([cn], options) => {
          stored = options.file as string;
          return showOutput(profileEntry(cn as string), cn as string);
        },
      },
    });
    render("/certificate-profiles/myProfile/configuration");

    const editor = await findByCy(
      "certificate-profiles-tab-configuration-textbox-profile-config"
    );
    await waitFor(() => expect(editor).toHaveValue(PROFILE_CONFIG));
    const configCall = server
      .callsOf("certprofile_show")
      .find((c) => c.options.out !== undefined);
    expect(configCall?.args).toEqual(["myProfile"]);

    const save = byCy("certificate-profiles-tab-configuration-button-save");
    expect(save).toBeDisabled();
    await user.type(editor, "policyset.extra=1{enter}");
    expect(
      screen.getByText("The configuration has unsaved changes.")
    ).toBeInTheDocument();
    await user.click(save);

    expect(
      await screen.findByText(
        'Configuration of certificate profile "myProfile" saved'
      )
    ).toBeInTheDocument();
    expect(server.callsOf("certprofile_mod")[0].options).toEqual(
      expect.objectContaining({
        file: PROFILE_CONFIG + "policyset.extra=1\n",
      })
    );
    expect(
      server.callsOf("certprofile_mod")[0].options.description
    ).toBeUndefined();
    // reloaded from the server afterwards: no unsaved changes
    await waitFor(() => expect(save).toBeDisabled());
    expect(editor).toHaveValue(PROFILE_CONFIG + "policyset.extra=1\n");
  });

  it("shows the server's rejection at the editor and keeps the text", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_show: showHandler(),
        certprofile_mod: () =>
          rpcError(
            4301,
            "CertificateOperationError",
            "Certificate operation cannot be completed: Invalid profile"
          ),
      },
    });
    render("/certificate-profiles/myProfile/configuration");
    const editor = await findByCy(
      "certificate-profiles-tab-configuration-textbox-profile-config"
    );
    await waitFor(() => expect(editor).toHaveValue(PROFILE_CONFIG));
    await user.clear(editor);
    await user.type(editor, "broken");
    await user.click(
      byCy("certificate-profiles-tab-configuration-button-save")
    );

    const alert = await findByCy(
      "certificate-profiles-tab-configuration-error"
    );
    expect(alert).toHaveTextContent("The server rejected the configuration");
    expect(alert).toHaveTextContent("Invalid profile");
    expect(
      byCy("certificate-profiles-tab-configuration-helper-profile-config-error")
    ).toHaveTextContent("Invalid profile");
    expect(editor).toHaveValue("broken");
    expect(editor).toHaveAttribute("aria-invalid", "true");

    await user.click(
      byCy("certificate-profiles-tab-configuration-button-revert")
    );
    // the editor is re-mounted (it forgets an uploaded file name)
    expect(
      byCy("certificate-profiles-tab-configuration-textbox-profile-config")
    ).toHaveValue(PROFILE_CONFIG);
  });

  it("does not blame the text for missing privileges", async () => {
    const user = userEvent.setup();
    server = mockIpaServer({
      handlers: {
        certprofile_show: showHandler(),
        certprofile_mod: () =>
          rpcError(
            2100,
            "ACIError",
            "Insufficient access: Insufficient privilege to modify a certificate profile."
          ),
      },
    });
    render("/certificate-profiles/myProfile/configuration");
    const editor = await findByCy(
      "certificate-profiles-tab-configuration-textbox-profile-config"
    );
    await waitFor(() => expect(editor).toHaveValue(PROFILE_CONFIG));
    await user.type(editor, "x");
    await user.click(
      byCy("certificate-profiles-tab-configuration-button-save")
    );
    expect(
      await findByCy("certificate-profiles-tab-configuration-error")
    ).toHaveTextContent("Insufficient privilege");
    expect(editor).not.toHaveAttribute("aria-invalid", "true");
  });

  it("downloads the configuration", async () => {
    const user = userEvent.setup();
    downloads = captureDownloads();
    server = mockIpaServer({
      handlers: { certprofile_show: showHandler() },
    });
    render("/certificate-profiles/myProfile/configuration");
    const editor = await findByCy(
      "certificate-profiles-tab-configuration-textbox-profile-config"
    );
    await waitFor(() => expect(editor).toHaveValue(PROFILE_CONFIG));
    await user.click(
      byCy("certificate-profiles-tab-configuration-button-download")
    );
    expect(downloads.files.map((f) => f.name)).toEqual(["myProfile.cfg"]);
    expect(await readBlob(downloads.files[0].blob)).toBe(PROFILE_CONFIG);
  });

  it("shows 'not found' for a profile that does not exist", async () => {
    server = mockIpaServer({
      handlers: {
        certprofile_show: () =>
          rpcError(4001, "NotFound", "nope: Certificate Profile not found"),
      },
    });
    render("/certificate-profiles/nope");
    expect(await findByCy("not-found-page")).toHaveTextContent(
      '"nope" does not exist or was deleted.'
    );
  });
});
