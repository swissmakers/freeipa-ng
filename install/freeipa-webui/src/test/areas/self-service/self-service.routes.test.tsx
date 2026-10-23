/**
 * Route of the "self-service" area (/profile) and the profile pages of the
 * identities that have no IPA user page: AD users (their ID override in the
 * Default Trust View) and hosts/services.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router";
import ProfilePage from "src/pages/SelfService/ProfilePage";
import {
  adUserMetadata,
  metadataFor,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import { mockIpaServer, MockIpaServer, showOutput } from "src/test/rpcMock";
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("self-service", {
  profile: "ad-self-service",
  implemented: ["profile"],
});

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const TIMEOUT = { timeout: 15000 };

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement | null;

describe("ProfilePage", () => {
  it("redirects IPA users to their user page", async () => {
    renderWithProviders(
      <Routes>
        <Route path="/profile" element={<ProfilePage />} />
        <Route path="/active-users/:uid" element={<div>user page</div>} />
      </Routes>,
      { route: "/profile", metadata: selfServiceMetadata() }
    );
    expect(await screen.findByText("user page")).toBeInTheDocument();
  });

  it(
    "shows the ID override of an AD user in the Default Trust View",
    { timeout: 30000 },
    async () => {
      server = mockIpaServer({
        handlers: {
          idoverrideuser_show: ([view, anchor]) =>
            showOutput({
              ipaanchoruuid: [":SID:S-1-5-21-1-2-3-1105"],
              ipaoriginaluid: [anchor],
              loginshell: ["/bin/bash"],
              description: [`override in ${view}`],
              attributelevelrights: {
                loginshell: "rscwo",
                description: "rsc",
              },
            }),
        },
      });
      renderWithProviders(<ProfilePage />, {
        route: "/profile",
        metadata: adUserMetadata(),
      });
      expect(
        await screen.findByRole(
          "heading",
          { level: 1, name: /aduser@ad\.test/ },
          TIMEOUT
        )
      ).toBeInTheDocument();
      expect(byCy("ad-user-profile")).toBeInTheDocument();
      await waitFor(
        () =>
          expect(server!.callsOf("idoverrideuser_show")[0]?.args).toEqual([
            "default trust view",
            "aduser@ad.test",
          ]),
        TIMEOUT
      );
    }
  );

  it(
    "lets a host change the attributes its ACI allows",
    { timeout: 30000 },
    async () => {
      server = mockIpaServer({
        handlers: {
          host_show: ([fqdn]) =>
            showOutput({
              fqdn: [fqdn],
              krbprincipalname: [`host/${fqdn}@IPA.TEST`],
              description: ["old"],
              nsosversion: ["EL10"],
              has_keytab: true,
              attributelevelrights: {
                description: "rscwo",
                nsosversion: "rscwo",
                fqdn: "rsc",
              },
            }),
          host_mod: () => showOutput({}),
        },
      });
      renderWithProviders(<ProfilePage />, {
        route: "/profile",
        metadata: metadataFor(
          { object: "host", arguments: ["client.ipa.test"] },
          { fqdn: ["client.ipa.test"] }
        ),
      });
      const description = (await screen.findByDisplayValue(
        "old",
        undefined,
        TIMEOUT
      )) as HTMLTextAreaElement;
      expect(byCy("principal-profile-fqdn")).toHaveAttribute("readonly");
      await userEvent.clear(description);
      await userEvent.type(description, "new description");
      await userEvent.click(byCy("profile-button-save")!);
      await waitFor(() => expect(server!.callsOf("host_mod")).toHaveLength(1));
      expect(server!.callsOf("host_mod")[0].args).toEqual(["client.ipa.test"]);
      // only the changed attribute is sent
      expect(server!.callsOf("host_mod")[0].options).toEqual(
        expect.objectContaining({ description: "new description" })
      );
      expect(server!.callsOf("host_mod")[0].options).not.toHaveProperty(
        "nsosversion"
      );
    }
  );
});
