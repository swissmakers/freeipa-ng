import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
  configure,
} from "@testing-library/react";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
} from "src/test/rpcMock";
import { renderWithProviders } from "src/test/render";
import DomainLevel from "src/pages/DomainLevel/DomainLevel";
import { metadata, serverEntry } from "./fixtures";

// The whole suite runs in parallel: allow slow renders and requests
configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const servers = findOutput([
  serverEntry("ipa1.ipa.test", { ipamaxdomainlevel: ["2"] }),
  serverEntry("ipa2.ipa.test", {
    ipamindomainlevel: ["0"],
    ipamaxdomainlevel: ["1"],
  }),
]);

describe("DomainLevel", { timeout: 30000 }, () => {
  it("shows the current level and the levels all servers support", async () => {
    server = mockIpaServer({
      handlers: {
        domainlevel_get: () => ({ result: 1 }),
        server_find: () => servers,
      },
    });
    renderWithProviders(<DomainLevel />, {
      route: "/domain-level",
      metadata: metadata(),
    });
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-current']")
      ).toHaveTextContent("1")
    );
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-supported']")
      ).toHaveTextContent("1 to 1")
    );
    expect(screen.getByText("ipa2.ipa.test")).toBeInTheDocument();
  });

  it("sets the domain level with domainlevel_set and updates the global level", async () => {
    let level = 0;
    server = mockIpaServer({
      handlers: {
        domainlevel_get: () => ({ result: level }),
        domainlevel_set: ([value]) => {
          level = Number(value);
          return { result: level };
        },
        server_find: () => servers,
      },
    });
    const { store } = renderWithProviders(<DomainLevel />, {
      route: "/domain-level",
      metadata: metadata(),
    });
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-current']")
      ).toHaveTextContent("0")
    );
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-supported']")
      ).toHaveTextContent("1 to 1")
    );
    fireEvent.click(screen.getByRole("button", { name: "Set domain level" }));
    const modal = await screen.findByRole("dialog");
    const input = within(modal).getByLabelText(/Level/) as HTMLInputElement;
    // proposes the next level all servers support
    expect(input.value).toBe("1");
    fireEvent.click(within(modal).getByRole("button", { name: "Set" }));

    await waitFor(() =>
      expect(server!.callsOf("domainlevel_set")).toHaveLength(1)
    );
    expect(server.callsOf("domainlevel_set")[0].args).toEqual([1]);
    expect(
      await screen.findByText("Domain level set to 1")
    ).toBeInTheDocument();
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-current']")
      ).toHaveTextContent("1")
    );
    expect(store.getState().global.domainLevel).toBe(1);
  });

  it("shows why the server refuses a level", async () => {
    server = mockIpaServer({
      handlers: {
        domainlevel_get: () => ({ result: 1 }),
        domainlevel_set: () =>
          rpcError(
            4032,
            "InvalidDomainLevelError",
            "Domain Level cannot be lowered."
          ),
        server_find: () => servers,
      },
    });
    renderWithProviders(<DomainLevel />, {
      route: "/domain-level",
      metadata: metadata(),
    });
    await waitFor(() =>
      expect(
        document.querySelector("[data-cy='domain-level-current']")
      ).toHaveTextContent("1")
    );
    fireEvent.click(screen.getByRole("button", { name: "Set domain level" }));
    const modal = await screen.findByRole("dialog");
    const input = within(modal).getByLabelText(/Level/);
    // all servers support only the current level: nothing to set
    expect((input as HTMLInputElement).value).toBe("1");
    expect(
      within(modal).getByText("This is the current domain level.")
    ).toBeInTheDocument();
    expect(within(modal).getByRole("button", { name: "Set" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "x" } });
    expect(
      within(modal).getByText("Enter a whole number.")
    ).toBeInTheDocument();
    expect(within(modal).getByRole("button", { name: "Set" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "0" } });
    fireEvent.click(within(modal).getByRole("button", { name: "Set" }));
    expect(
      await within(modal).findByText("Domain Level cannot be lowered.")
    ).toBeInTheDocument();
  });
});
