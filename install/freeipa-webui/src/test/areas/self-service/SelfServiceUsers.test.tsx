/**
 * Users search of the self-service menu (/active-users for non-admins).
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, configure, screen, waitFor } from "@testing-library/react";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import {
  adminMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import SelfServiceUsers from "src/pages/SelfService/SelfServiceUsers";
// The core page switches to the self-service variant by menu profile
import ActiveUsers from "src/pages/ActiveUsers/ActiveUsers";

configure({ asyncUtilTimeout: 15000 });
const TIMEOUT = 30000;

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement | null;

const USERS: Record<string, Record<string, unknown>> = {
  admin: { uid: ["admin"], sn: ["Administrator"], uidnumber: ["1000"] },
  jdoe: {
    uid: ["jdoe"],
    givenname: ["John"],
    sn: ["Doe"],
    uidnumber: ["1001"],
    mail: ["jdoe@ipa.test"],
    telephonenumber: ["+41 1 234"],
    title: ["Engineer"],
    nsaccountlock: false,
  },
  locked: {
    uid: ["locked"],
    givenname: ["Lo"],
    sn: ["Cked"],
    uidnumber: ["1002"],
    nsaccountlock: true,
  },
};

const handlers = {
  user_find: (args: unknown[]) => {
    const criteria = String(args[0] ?? "");
    return findOutput(
      Object.keys(USERS)
        .filter((uid) => uid.includes(criteria))
        .map((uid) => ({ uid: [uid] }))
    );
  },
  user_show: (args: unknown[]) => {
    const uid = String(args[0]);
    return USERS[uid]
      ? showOutput(USERS[uid], uid)
      : rpcError(4001, "NotFound", `${uid}: user not found`);
  },
};

describe("SelfServiceUsers", () => {
  it(
    "lists all users (pkey-only find with sizelimit 0, then show of the page)",
    async () => {
      server = mockIpaServer({ handlers });
      renderWithProviders(<SelfServiceUsers />, {
        route: "/active-users",
        metadata: selfServiceMetadata(),
      });

      expect(await screen.findByText("Engineer")).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "admin" })).toHaveAttribute(
        "href",
        "/active-users/admin"
      );
      expect(screen.getByRole("link", { name: "jdoe" })).toBeInTheDocument();
      expect(byCy("table-row-locked-disabled")).toHaveTextContent("Disabled");
      expect(byCy("table-row-jdoe-disabled")).toHaveTextContent("Enabled");
      // the own entry is marked
      expect(byCy("active-users-label-you")).toHaveTextContent("You");
      expect(
        document.querySelector(
          "tr[id='jdoe'] [data-cy='active-users-label-you']"
        )
      ).not.toBeNull();

      const find = server.callsOf("user_find")[0];
      expect(find.options).toMatchObject({ pkey_only: true, sizelimit: 0 });
      const shown = server
        .callsOf("user_show")
        .filter((c) => c.inBatch)
        .map((c) => c.args[0]);
      expect(shown).toEqual(["admin", "jdoe", "locked"]);

      // no admin actions (legacy hides them in self-service)
      for (const action of ["add", "delete", "enable", "disable"]) {
        expect(byCy("active-users-button-" + action)).toBeNull();
      }
      expect(screen.queryByRole("checkbox")).toBeNull();
    },
    TIMEOUT
  );

  it(
    "passes the search criteria and shows an empty state",
    async () => {
      server = mockIpaServer({ handlers });
      renderWithProviders(<SelfServiceUsers />, {
        route: "/active-users?search=nomatch",
        metadata: selfServiceMetadata(),
      });
      expect(await screen.findByText("No results found")).toBeInTheDocument();
      expect(server.callsOf("user_find")[0].args).toEqual(["nomatch"]);
      expect(server.callsOf("user_show")).toHaveLength(0);
    },
    TIMEOUT
  );

  it(
    "paginates in the browser",
    async () => {
      server = mockIpaServer({ handlers });
      renderWithProviders(<SelfServiceUsers />, {
        route: "/active-users?size=2&p=2",
        metadata: selfServiceMetadata(),
      });
      expect(
        await screen.findByRole("link", { name: "locked" })
      ).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "admin" })).toBeNull();
      const shown = server
        .callsOf("user_show")
        .filter((c) => c.inBatch)
        .map((c) => c.args[0]);
      expect(shown).toEqual(["locked"]);
    },
    TIMEOUT
  );

  it(
    "shows the server error",
    async () => {
      server = mockIpaServer({
        handlers: {
          user_find: () =>
            rpcError(2100, "ACIError", "Insufficient access: denied"),
        },
      });
      renderWithProviders(<SelfServiceUsers />, {
        route: "/active-users",
        metadata: selfServiceMetadata(),
      });
      expect(
        await screen.findByText("Insufficient access: denied")
      ).toBeInTheDocument();
      expect(byCy("active-users-table-error")).not.toBeNull();
    },
    TIMEOUT
  );
});

describe("ActiveUsers (core route element)", () => {
  it(
    "renders the self-service users search for self-service users",
    async () => {
      server = mockIpaServer({ handlers });
      renderWithProviders(<ActiveUsers />, {
        route: "/active-users",
        metadata: selfServiceMetadata(),
      });
      expect(await screen.findByText("Engineer")).toBeInTheDocument();
      expect(byCy("active-users-label-you")).not.toBeNull();
      expect(byCy("active-users-button-add")).toBeNull();
    },
    TIMEOUT
  );

  it(
    "keeps the admin page for administrators",
    async () => {
      server = mockIpaServer({
        handlers: {
          ...handlers,
          user_find: () => findOutput([{ uid: ["admin"] }]),
        },
      });
      renderWithProviders(<ActiveUsers />, {
        route: "/active-users",
        metadata: adminMetadata(),
      });
      await waitFor(() =>
        expect(byCy("active-users-button-add")).not.toBeNull()
      );
      expect(byCy("active-users-label-you")).toBeNull();
    },
    TIMEOUT
  );
});
