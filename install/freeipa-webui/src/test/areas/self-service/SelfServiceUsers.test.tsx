import React from "react";
import { afterEach, expect, it } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import { Route, Routes } from "react-router";
import { mockIpaServer } from "src/test/rpcMock";
import { renderWithProviders, selfServiceMetadata } from "src/test/render";
import SelfServiceUsers from "src/pages/SelfService/SelfServiceUsers";

afterEach(cleanup);
it("redirects directory bookmarks to the own profile without querying users", async () => {
  const server = mockIpaServer({ handlers: {} });
  try {
    renderWithProviders(
      <Routes>
        <Route path="/active-users" element={<SelfServiceUsers />} />
        <Route path="/profile" element={<div>Own profile</div>} />
      </Routes>,
      { route: "/active-users", metadata: selfServiceMetadata() }
    );
    expect(await screen.findByText("Own profile")).toBeInTheDocument();
    expect(server.callsOf("user_find")).toHaveLength(0);
    expect(server.callsOf("user_show")).toHaveLength(0);
  } finally {
    server.restore();
  }
});
