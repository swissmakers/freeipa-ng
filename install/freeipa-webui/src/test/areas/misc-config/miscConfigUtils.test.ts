import { describe, expect, it } from "vitest";
import {
  apiToServiceDelegation,
  canWrite,
  failedMembersOf,
  firstValue,
  invalidDomainIndexes,
  isProtectedServiceDelegation,
  isTrue,
  isValidDomainName,
  isValidPasskeyMapping,
  messagesOf,
  normalizeDomains,
  parsePasskey,
  permissionKindOf,
  stringList,
} from "src/utils/miscConfigUtils";
import { PASSKEY_DISCOVERABLE, PASSKEY_SERVER_SIDE } from "./fixtures";

describe("miscConfigUtils", () => {
  it("reads single and multi-valued attributes", () => {
    expect(firstValue(["a", "b"])).toBe("a");
    expect(firstValue("a")).toBe("a");
    expect(firstValue(undefined)).toBe("");
    expect(stringList("x")).toEqual(["x"]);
    expect(stringList(["x", 1])).toEqual(["x", "1"]);
    expect(stringList(undefined)).toEqual([]);
    expect(isTrue([true])).toBe(true);
    expect(isTrue(["TRUE"])).toBe(true);
    expect(isTrue("FALSE")).toBe(false);
    expect(isTrue(undefined)).toBe(false);
  });

  it("evaluates attribute level rights like w_if_no_aci", () => {
    expect(canWrite(undefined, "x")).toBe(true);
    expect(canWrite({ x: "rscwo" }, "x")).toBe(true);
    expect(canWrite({ x: "rsc" }, "x")).toBe(false);
    expect(canWrite({ objectclass: "rscwo" }, "x")).toBe(true);
    expect(canWrite({ objectclass: "rsc" }, "x")).toBe(false);
  });

  it("keeps informational messages but not VersionMissing", () => {
    expect(
      messagesOf({
        messages: [
          { type: "warning", name: "VersionMissing", message: "v" },
          {
            type: "warning",
            name: "KerberosTXTRecordCreationFailure",
            message: "m",
          },
        ],
      })
    ).toEqual([
      {
        type: "warning",
        name: "KerberosTXTRecordCreationFailure",
        message: "m",
      },
    ]);
    expect(messagesOf({})).toEqual([]);
  });

  it("validates realm domain names and finds invalid or duplicate rows", () => {
    expect(isValidDomainName("ipa.test")).toBe(true);
    expect(isValidDomainName("ipa.test.")).toBe(true);
    expect(isValidDomainName("_msdcs.ad.example")).toBe(true);
    expect(isValidDomainName("bad domain")).toBe(false);
    expect(isValidDomainName("-bad.example")).toBe(false);
    expect(isValidDomainName("")).toBe(false);
    expect(
      invalidDomainIndexes(["ipa.test", "", "IPA.test.", "bad name"])
    ).toEqual([2, 3]);
    expect(normalizeDomains([" a.test ", "", "b.test"])).toEqual([
      "a.test",
      "b.test",
    ]);
  });

  it("parses passkey mappings like IPA.passkey_parse_id", () => {
    expect(parsePasskey(PASSKEY_SERVER_SIDE)).toEqual({
      id: "ETK9zhIQE3urwRxDNmPQR6kSzSRbrv3Qs4tQAjVigNk=",
      discoverable: false,
    });
    expect(parsePasskey(PASSKEY_DISCOVERABLE)?.discoverable).toBe(true);
    expect(parsePasskey("not a passkey")).toBeUndefined();
    expect(isValidPasskeyMapping(PASSKEY_SERVER_SIDE)).toBe(true);
    expect(isValidPasskeyMapping(PASSKEY_DISCOVERABLE)).toBe(true);
    expect(isValidPasskeyMapping("passkey:abc,de f")).toBe(false);
    expect(isValidPasskeyMapping("passkey:abc")).toBe(false);
    expect(isValidPasskeyMapping("abc,def")).toBe(false);
  });

  it("classifies permissions like aci.permission_managed_policy", () => {
    expect(permissionKindOf(["SYSTEM", "V2", "MANAGED"])).toEqual({
      managed: true,
      system: false,
    });
    expect(permissionKindOf(["SYSTEM"])).toEqual({
      managed: false,
      system: true,
    });
    expect(permissionKindOf(["V2"])).toEqual({ managed: false, system: false });
    expect(permissionKindOf(undefined)).toEqual({
      managed: false,
      system: false,
    });
  });

  it("converts service delegation entries and failed members", () => {
    expect(
      apiToServiceDelegation({
        cn: ["r1"],
        memberprincipal: ["HTTP/a.ipa.test@IPA.TEST"],
        ipaallowedtarget_servicedelegationtarget: ["t1"],
      })
    ).toEqual({
      cn: "r1",
      memberPrincipals: ["HTTP/a.ipa.test@IPA.TEST"],
      targets: ["t1"],
    });
    expect(
      failedMembersOf({
        failed: {
          failed_memberprincipal: {
            memberprincipal: [["x/y@IPA.TEST", "no matching entry found"]],
          },
          ipaallowedtarget: { servicedelegationtarget: [] },
        },
      })
    ).toEqual([{ name: "x/y@IPA.TEST", reason: "no matching entry found" }]);
    expect(failedMembersOf({})).toEqual([]);
    expect(isProtectedServiceDelegation("rule", "ipa-http-delegation")).toBe(
      true
    );
    expect(
      isProtectedServiceDelegation("target", "ipa-ldap-delegation-targets")
    ).toBe(true);
    expect(isProtectedServiceDelegation("target", "mine")).toBe(false);
  });
});
