/**
 * Unit tests of the "self-service" area live in this folder.
 * The profile page is the area's only route so far.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import { Route, Routes } from "react-router";
import ProfilePage from "src/pages/SelfService/ProfilePage";
import {
  adUserMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import { describeAreaRoutes } from "src/test/areaRoutes";

describeAreaRoutes("self-service", {
  profile: "ad-self-service",
  implemented: ["profile"],
});

afterEach(() => cleanup());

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

  it("shows the profile placeholder for AD users", async () => {
    renderWithProviders(<ProfilePage />, {
      route: "/profile",
      metadata: adUserMetadata(),
    });
    expect(
      await screen.findByRole(
        "heading",
        { level: 1, name: "Profile" },
        { timeout: 15000 }
      )
    ).toBeInTheDocument();
  });
});
