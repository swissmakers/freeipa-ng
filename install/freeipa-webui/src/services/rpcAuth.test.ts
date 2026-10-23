import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { authApi } from "./rpcAuth";
import { setupStore } from "src/store/store";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { resetSessionStateForTests } from "./session/sessionState";

const bootstrapHandlers = (whoami: Record<string, unknown>) => ({
  config_show: () => showOutput({ ipasearchrecordslimit: ["100"] }),
  whoami: () => whoami,
  env: () => ({
    result: { api_version: "2.257", version: "4.13.4", realm: "IPA.TEST" },
    count: 3,
    total: 3,
    summary: null,
  }),
  dns_is_enabled: () => ({ result: true, value: "", summary: null }),
  trustconfig_show: () => rpcError(4001, "NotFound", "not configured"),
  domainlevel_get: () => ({ result: 1 }),
  ca_is_enabled: () => ({ result: true, value: "", summary: null }),
  vaultconfig_show: () =>
    showOutput({ kra_server_server: ["webui1.ipa.test"] }),
  kra_is_enabled: () => ({ result: true, value: "", summary: null }),
});

let server: MockIpaServer;

beforeEach(() => resetSessionStateForTests());
afterEach(() => {
  server?.restore();
  vi.restoreAllMocks();
});

describe("userMetadata (initial batch)", () => {
  it("loads admin identity, profile and feature flags", async () => {
    server = mockIpaServer({
      handlers: {
        ...bootstrapHandlers({
          object: "user",
          command: "user_show/1",
          arguments: ["admin"],
        }),
        user_show: () =>
          showOutput({
            uid: ["admin"],
            cn: ["Administrator"],
            memberof_group: ["admins", "trust admins"],
          }),
      },
    });
    const store = setupStore();
    const result = await store.dispatch(
      authApi.endpoints.userMetadata.initiate()
    );
    expect(result.error).toBeUndefined();
    const global = store.getState().global;
    expect(global.loggedInUser).toBe("admin");
    expect(global.identity).toMatchObject({
      kind: "user",
      displayName: "Administrator",
      isAdmin: true,
    });
    expect(global.profile).toBe("admin");
    expect(global.dnsIsEnabled).toBe(true);
    expect(global.caIsEnabled).toBe(true);
    expect(global.kraIsEnabled).toBe(true);
    expect(global.trustIsEnabled).toBe(false);
    expect(global.environment.api_version).toBe("2.257");
    // identity entry is read with all attributes (memberof*)
    expect(server.callsOf("user_show")[0]).toMatchObject({
      args: ["admin"],
      options: { all: true, version: "2.257" },
    });
  });

  it("uses the AD user name, not the joined arguments", async () => {
    server = mockIpaServer({
      principal: "aduser@AD.TEST",
      handlers: {
        ...bootstrapHandlers({
          object: "idoverrideuser",
          command: "idoverrideuser_show/1",
          arguments: ["default trust view", "aduser@ad.test"],
        }),
        idoverrideuser_show: () =>
          showOutput({ ipaoriginaluid: ["aduser@ad.test"] }),
      },
    });
    const store = setupStore();
    await store.dispatch(authApi.endpoints.userMetadata.initiate());
    const global = store.getState().global;
    expect(global.loggedInUser).toBe("aduser@ad.test");
    expect(global.profile).toBe("ad-self-service");
    expect(server.callsOf("idoverrideuser_show")[0].args).toEqual([
      "default trust view",
      "aduser@ad.test",
    ]);
    expect(server.callsOf("user_show")).toHaveLength(0);
  });

  it("detects self-service users", async () => {
    server = mockIpaServer({
      principal: "jdoe@IPA.TEST",
      handlers: {
        ...bootstrapHandlers({
          object: "user",
          command: "user_show/1",
          arguments: ["jdoe"],
        }),
        user_show: () =>
          showOutput({ uid: ["jdoe"], memberof_group: ["ipausers"] }),
      },
    });
    const store = setupStore();
    await store.dispatch(authApi.endpoints.userMetadata.initiate());
    expect(store.getState().global.profile).toBe("self-service");
  });

  it("is rejected when not logged in", async () => {
    server = mockIpaServer({ unauthorized: true });
    const store = setupStore();
    const result = await store.dispatch(
      authApi.endpoints.userMetadata.initiate()
    );
    expect(result.error).toBeDefined();
    expect(store.getState().global.loggedInUser).toBe("");
  });
});

describe("findOutput helper", () => {
  it("builds find results", () => {
    expect(findOutput([{ a: 1 }], { truncated: true })).toMatchObject({
      count: 1,
      truncated: true,
    });
  });
});
