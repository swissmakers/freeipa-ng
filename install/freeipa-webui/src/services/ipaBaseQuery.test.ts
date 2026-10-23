import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { waitFor } from "@testing-library/react";
import { api, getBatchCommand, getCommand } from "./rpc";
import {
  applyApiVersion,
  findTruncation,
  TRUNCATED_ALERT_NAME,
} from "./ipaBaseQuery";
import {
  completeInteractiveReauth,
  getDetectedApiVersion,
  resetSessionStateForTests,
  setReloadHandler,
  beginLogout,
  endLogout,
} from "./session/sessionState";
import { setupStore } from "src/store/store";
import { userMetadataLoaded } from "src/store/Global/global-slice";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata } from "src/test/render";
import { isIpaRpcQueryError } from "./rpcErrors";
import { setKerberosAutoLoginDisabled } from "./session/login";

// Test-only endpoints on top of the real api (same baseQuery)
const testApi = api.injectEndpoints({
  endpoints: (build) => ({
    testUserFind: build.query<unknown, string>({
      query: (search) =>
        getCommand({
          method: "user_find",
          params: [[search], { pkey_only: true, version: "2.254" }],
        }),
    }),
    testShowStrict: build.query<unknown, string>({
      query: (uid) => getCommand({ method: "user_show", params: [[uid], {}] }),
      extraOptions: { rejectRpcErrors: true },
    }),
    testBatch: build.mutation<unknown, string[]>({
      query: (uids) =>
        getBatchCommand(
          uids.map((uid) => ({
            method: "user_show",
            params: [[uid], { version: "2.254" }],
          })),
          "2.254"
        ),
    }),
  }),
});

let server: MockIpaServer;
let reloads: string[];

const newStore = (loggedIn = true) => {
  const store = setupStore();
  if (loggedIn) store.dispatch(userMetadataLoaded(adminMetadata()));
  return store;
};

beforeEach(() => {
  resetSessionStateForTests();
  setKerberosAutoLoginDisabled(false);
  reloads = [];
  setReloadHandler((reason) => reloads.push(reason));
});

afterEach(() => {
  server?.restore();
  vi.restoreAllMocks();
});

describe("ipaBaseQuery: API version", () => {
  it("detects the API version with ping and sends it instead of hard-coded ones", async () => {
    server = mockIpaServer({
      apiVersion: "2.257",
      handlers: { user_find: () => findOutput([{ uid: ["admin"] }]) },
    });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate(""));

    expect(server.calls[0].method).toBe("ping");
    expect(server.calls[0].options.version).toBeUndefined();
    expect(getDetectedApiVersion()).toBe("2.257");
    const find = server.callsOf("user_find")[0];
    expect(find.version).toBe("2.257");
    expect(find.options.pkey_only).toBe(true);
  });

  it("pings only once for concurrent requests", async () => {
    server = mockIpaServer({
      handlers: { user_find: () => findOutput([]) },
    });
    const store = newStore();
    await Promise.all([
      store.dispatch(testApi.endpoints.testUserFind.initiate("a")),
      store.dispatch(testApi.endpoints.testUserFind.initiate("b")),
    ]);
    expect(server.callsOf("ping")).toHaveLength(1);
    expect(server.callsOf("user_find")).toHaveLength(2);
  });

  it("sets the version of the batch and of every sub-command", async () => {
    server = mockIpaServer({
      apiVersion: "2.300",
      handlers: { user_show: ([uid]) => showOutput({ uid: [uid] }) },
    });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testBatch.initiate(["a", "b"]));
    expect(server.callsOf("batch")[0].version).toBe("2.300");
    for (const call of server.callsOf("user_show")) {
      expect(call.options.version).toBe("2.300");
    }
  });

  it("probes once and falls back to env.api_version without a parsable ping", async () => {
    server = mockIpaServer({
      handlers: {
        ping: () => ({ summary: "something else" }),
        user_find: () => findOutput([]),
      },
    });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("a"));
    await store.dispatch(testApi.endpoints.testUserFind.initiate("b"));
    expect(server.callsOf("ping")).toHaveLength(1);
    // adminMetadata() has environment.api_version 2.257
    expect(server.callsOf("user_find").map((c) => c.version)).toEqual([
      "2.257",
      "2.257",
    ]);
  });

  it("applyApiVersion never mutates the request and removes unknown versions", () => {
    const args = {
      url: "ipa/session/json",
      method: "POST",
      body: { method: "user_show", params: [["a"], { version: "2.254" }] },
    };
    const copy = applyApiVersion(args, undefined);
    expect(args.body.params[1]).toEqual({ version: "2.254" });
    expect(copy.body.params?.[1]).toEqual({});
    const withVersion = applyApiVersion(
      { url: "/ipa/session/json", body: { method: "ping" } },
      "2.257"
    );
    expect(withVersion.body.params).toEqual([[], { version: "2.257" }]);
  });
});

describe("ipaBaseQuery: session expiry", () => {
  it("re-authenticates silently with Kerberos and repeats the request", async () => {
    server = mockIpaServer({
      kerberosOk: true,
      unauthorized: true,
      handlers: { user_find: () => findOutput([{ uid: ["a"] }]) },
    });
    const store = newStore();
    const result = await store.dispatch(
      testApi.endpoints.testUserFind.initiate("")
    );
    expect(result.error).toBeUndefined();
    expect(
      server.requests.some((r) => r.url === "/ipa/session/login_kerberos")
    ).toBe(true);
    expect(server.callsOf("user_find")).toHaveLength(1);
    expect(store.getState().session.reauthRequired).toBe(false);
  });

  it("opens the login dialog, queues the requests and repeats them after login", async () => {
    server = mockIpaServer({
      handlers: { user_find: () => findOutput([{ uid: ["a"] }]) },
    });
    const store = newStore();
    // first request detects the version
    await store.dispatch(testApi.endpoints.testUserFind.initiate("first"));
    server.setUnauthorized(true);

    const pending = Promise.all([
      store.dispatch(testApi.endpoints.testUserFind.initiate("x")),
      store.dispatch(testApi.endpoints.testUserFind.initiate("y")),
    ]);
    await waitFor(() =>
      expect(store.getState().session.reauthRequired).toBe(true)
    );
    // one Kerberos attempt for both requests
    expect(
      server.requests.filter((r) => r.url === "/ipa/session/login_kerberos")
    ).toHaveLength(1);

    server.setUnauthorized(false);
    completeInteractiveReauth(true);
    const results = await pending;
    expect(results.every((r) => r.error === undefined)).toBe(true);
    expect(server.callsOf("user_find").map((c) => c.args[0])).toEqual([
      "first",
      "x",
      "y",
    ]);
  });

  it("fails the queued requests when the dialog is cancelled", async () => {
    server = mockIpaServer({ unauthorized: true });
    const store = newStore();
    const pending = store.dispatch(testApi.endpoints.testUserFind.initiate(""));
    await waitFor(() =>
      expect(store.getState().session.reauthRequired).toBe(true)
    );
    completeInteractiveReauth(false);
    const result = await pending;
    expect(result.error).toMatchObject({ originalStatus: 401 });
  });

  it("does not open the dialog before the first login (login page)", async () => {
    server = mockIpaServer({ unauthorized: true });
    const store = newStore(false);
    const result = await store.dispatch(
      testApi.endpoints.testUserFind.initiate("")
    );
    expect(result.error).toMatchObject({ originalStatus: 401 });
    expect(store.getState().session.reauthRequired).toBe(false);
    // short-circuited after the failed ping: no second 401 round trip
    expect(server.callsOf("user_find")).toHaveLength(0);
  });

  it("does not log in silently after an explicit logout", async () => {
    setKerberosAutoLoginDisabled(true);
    server = mockIpaServer({ unauthorized: true, kerberosOk: true });
    const store = newStore(false);
    await store.dispatch(testApi.endpoints.testUserFind.initiate(""));
    expect(
      server.requests.some((r) => r.url === "/ipa/session/login_kerberos")
    ).toBe(false);
  });

  it("does not re-authenticate while logging out", async () => {
    server = mockIpaServer({ kerberosOk: true });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("v"));
    server.setUnauthorized(true);
    beginLogout();
    const result = await store.dispatch(
      testApi.endpoints.testUserFind.initiate("w")
    );
    endLogout();
    expect(result.error).toMatchObject({ originalStatus: 401 });
    expect(store.getState().session.reauthRequired).toBe(false);
  });
});

describe("ipaBaseQuery: server identity", () => {
  it("reloads when the principal changes", async () => {
    server = mockIpaServer({ handlers: { user_find: () => findOutput([]) } });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("1"));
    expect(reloads).toEqual([]);
    server.setPrincipal("jdoe@IPA.TEST");
    await store.dispatch(testApi.endpoints.testUserFind.initiate("2"));
    expect(reloads).toEqual(["principal"]);
  });

  it("ignores the case of the principal", async () => {
    server = mockIpaServer({ handlers: { user_find: () => findOutput([]) } });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("1"));
    server.setPrincipal("ADMIN@ipa.test");
    await store.dispatch(testApi.endpoints.testUserFind.initiate("2"));
    expect(reloads).toEqual([]);
  });

  it("reloads when the server version changes", async () => {
    server = mockIpaServer({ handlers: { user_find: () => findOutput([]) } });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("1"));
    server.setServerVersion("5.0.0");
    await store.dispatch(testApi.endpoints.testUserFind.initiate("2"));
    expect(reloads).toEqual(["server-version"]);
  });
});

describe("ipaBaseQuery: results and errors", () => {
  it("warns once when a search result is truncated", async () => {
    server = mockIpaServer({
      handlers: {
        user_find: () =>
          findOutput([{ uid: ["a"] }, { uid: ["b"] }], { truncated: true }),
      },
    });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate("1"));
    await store.dispatch(testApi.endpoints.testUserFind.initiate("2"));
    const alerts = store
      .getState()
      .alerts.filter((a) => a.name === TRUNCATED_ALERT_NAME);
    expect(alerts).toHaveLength(1);
    expect(alerts[0].variant).toBe("warning");
    expect(alerts[0].title).toContain("Displaying the first 2 results");
  });

  it("finds truncation in batch results", () => {
    expect(
      findTruncation({
        result: {
          results: [{ truncated: false }, { truncated: true, count: 7 }],
        },
      })
    ).toEqual({ count: 7 });
    expect(findTruncation({ result: { truncated: false } })).toBeUndefined();
  });

  it("passes JSON-RPC errors as data by default", async () => {
    server = mockIpaServer({
      handlers: { user_find: () => rpcError(4001, "NotFound", "no such user") },
    });
    const store = newStore();
    const result = await store.dispatch(
      testApi.endpoints.testUserFind.initiate("")
    );
    expect(result.error).toBeUndefined();
    expect((result.data as { error: { code: number } }).error.code).toBe(4001);
  });

  it("returns JSON-RPC errors as RTK errors with rejectRpcErrors", async () => {
    server = mockIpaServer({
      handlers: { user_show: () => rpcError(4001, "NotFound", "no such user") },
    });
    const store = newStore();
    const result = await store.dispatch(
      testApi.endpoints.testShowStrict.initiate("x")
    );
    expect(isIpaRpcQueryError(result.error)).toBe(true);
    expect(result.error).toMatchObject({
      status: "CUSTOM_ERROR",
      error: "NotFound: no such user",
      data: { code: 4001, name: "NotFound", message: "no such user" },
    });
  });

  it("sends the UI language as Accept-Language", async () => {
    let language: string | null = null;
    const spy = vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async (input) => {
        const request = input as Request;
        language = request.headers.get("Accept-Language");
        return new Response(
          JSON.stringify({
            result: { summary: "IPA server version 4.13.4. API version 2.257" },
            error: null,
            principal: "admin@IPA.TEST",
            version: "4.13.4",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      });
    const store = newStore();
    await store.dispatch(testApi.endpoints.testUserFind.initiate(""));
    expect(language).toBe("en");
    spy.mockRestore();
  });
});
