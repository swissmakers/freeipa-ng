import { describe, expect, it } from "vitest";
import {
  buildIdentity,
  displayNameOf,
  isAdminEntry,
  parseWhoami,
  profileOf,
  profilePathOf,
  whoamiShowMethod,
} from "./identityUtils";

describe("whoami parsing", () => {
  it.each([true, false])("uses the server privilege flag: %s", (privileged) => {
    const whoami = parseWhoami({
      object: "user",
      arguments: ["alice"],
      has_management_role: privileged,
    })!;
    expect(whoami.has_management_role).toBe(privileged);
    const identity = buildIdentity(whoami, {
      memberof_group: ["ipausers", "custom-app-users"],
      memberof_role: ["Basic User"],
    });
    expect(profileOf(identity)).toBe(privileged ? "admin" : "self-service");
  });

  it("parses an IPA user", () => {
    const whoami = parseWhoami({
      object: "user",
      command: "user_show/1",
      arguments: ["admin"],
    });
    expect(whoami).toEqual({
      object: "user",
      command: "user_show/1",
      arguments: ["admin"],
    });
    expect(whoamiShowMethod(whoami!)).toBe("user_show");
    const identity = buildIdentity(whoami!, {
      cn: ["Administrator"],
      memberof_group: ["admins"],
    });
    expect(identity).toMatchObject({
      kind: "user",
      pkey: "admin",
      displayName: "Administrator",
      isAdmin: true,
    });
    expect(profileOf(identity)).toBe("admin");
    expect(profilePathOf(identity)).toBe("/active-users/admin");
  });

  it("keeps the password expiration of IPA users", () => {
    const whoami = parseWhoami({ object: "user", arguments: ["jdoe"] })!;
    expect(
      buildIdentity(whoami, {
        krbpasswordexpiration: [{ __datetime__: "20261101120000Z" }],
      }).passwordExpiration
    ).toBe("20261101120000Z");
    expect(buildIdentity(whoami, {}).passwordExpiration).toBeUndefined();
  });

  it("parses an AD user (ID override in the Default Trust View)", () => {
    // ipaserver/plugins/whoami.py: two arguments
    const whoami = parseWhoami({
      object: "idoverrideuser",
      command: "idoverrideuser_show/1",
      arguments: ["default trust view", "aduser@ad.test"],
    })!;
    const identity = buildIdentity(whoami, {
      ipaoriginaluid: ["aduser@ad.test"],
    });
    expect(identity.kind).toBe("aduser");
    // the bug was: loggedInUser = "default trust view,aduser@ad.test"
    expect(identity.pkey).toBe("aduser@ad.test");
    expect(identity.idView).toBe("default trust view");
    expect(identity.displayName).toBe("aduser@ad.test");
    expect(profileOf(identity)).toBe("ad-self-service");
    expect(profilePathOf(identity)).toBe("/profile");
  });

  it("parses hosts and services", () => {
    const host = buildIdentity(
      parseWhoami({ object: "host", arguments: ["client.ipa.test"] })!,
      { fqdn: ["client.ipa.test"] }
    );
    expect(host).toMatchObject({ kind: "host", pkey: "client.ipa.test" });
    expect(profileOf(host)).toBe("self-service");
    expect(profilePathOf(host)).toBe("/profile");

    const service = buildIdentity(
      parseWhoami({
        object: "service",
        command: "service_show/1",
        arguments: ["HTTP/web.ipa.test@IPA.TEST"],
      })!,
      { krbprincipalname: ["HTTP/web.ipa.test@IPA.TEST"] }
    );
    expect(service).toMatchObject({
      kind: "service",
      pkey: "HTTP/web.ipa.test@IPA.TEST",
      displayName: "HTTP/web.ipa.test@IPA.TEST",
    });
  });

  it("rejects unusable whoami results", () => {
    expect(parseWhoami(undefined)).toBeNull();
    expect(parseWhoami({ object: "user", arguments: [] })).toBeNull();
    expect(parseWhoami({ arguments: ["x"] })).toBeNull();
    expect(
      whoamiShowMethod(parseWhoami({ object: "host", arguments: ["h"] })!)
    ).toBe("host_show");
  });
});

describe("admin detection (Application_controller.is_admin)", () => {
  it("admins group, directly or indirectly", () => {
    expect(isAdminEntry({ memberof_group: ["ipausers", "admins"] })).toBe(true);
    expect(isAdminEntry({ memberofindirect_group: ["admins"] })).toBe(true);
  });

  it("only roles with confirmed privileges", () => {
    expect(
      isAdminEntry({ memberof_role: ["helpdesk"], has_management_role: true })
    ).toBe(true);
    expect(isAdminEntry({ memberofindirect_role: ["x"] })).toBe(false);
  });

  it("everybody else is self-service", () => {
    expect(isAdminEntry({ memberof_group: ["ipausers"] })).toBe(false);
    expect(isAdminEntry({})).toBe(false);
    expect(isAdminEntry(undefined)).toBe(false);
    expect(
      profileOf(
        buildIdentity(
          { object: "user", command: "user_show/1", arguments: ["jdoe"] },
          { memberof_group: ["ipausers"] }
        )
      )
    ).toBe("self-service");
  });

  it("display name order: cn, displayname, gecos, principal, original uid", () => {
    expect(displayNameOf({ displayname: ["D"], gecos: ["G"] }, "x")).toBe("D");
    expect(displayNameOf({ gecos: ["G"] }, "x")).toBe("G");
    expect(displayNameOf({}, "fallback")).toBe("fallback");
  });
});
