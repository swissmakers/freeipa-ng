/**
 * Helpers of the "idoverrides-radius-idranges" area: form state helpers and
 * the conversion of the details commands' results.
 */
import { describe, expect, it } from "vitest";
import {
  base64ToPem,
  certificateToBase64,
  changedValues,
  firstValue,
  isAttrWritable,
  isValidUnsignedInt,
  listValue,
  rightsOf,
} from "src/utils/entryFormUtils";
import {
  apiToIdOverrideDetails,
  idOverridePath,
  idViewOverridesPath,
  isDefaultTrustView,
} from "src/utils/idOverrideUtils";
import { apiToRadiusServerDetails } from "src/utils/radiusServersUtils";
import {
  apiToIdRangeDetails,
  effectiveIdRange,
  idRangeVisibleFields,
  isIdRangeModifiable,
} from "src/utils/idRangesUtils";
import { USER_OVERRIDE, RADIUS_SERVER, idRange, CERT_BASE64 } from "./fixtures";

describe("entryFormUtils", () => {
  it("reads single and multi-valued attributes", () => {
    const entry = {
      uid: ["jdoe"],
      count: 3,
      usercertificate: [{ __base64__: "AAAA" }],
      ipasshpubkey: ["k1", "k2"],
    };
    expect(firstValue(entry, "uid")).toBe("jdoe");
    expect(firstValue(entry, "count")).toBe("3");
    expect(firstValue(entry, "missing")).toBe("");
    expect(firstValue(entry, "usercertificate")).toBe("AAAA");
    expect(listValue(entry, "ipasshpubkey")).toEqual(["k1", "k2"]);
    expect(listValue(entry, "usercertificate")).toEqual(["AAAA"]);
    expect(listValue(entry, "missing")).toEqual([]);
    expect(rightsOf(entry)).toEqual({});
    expect(rightsOf({ attributelevelrights: { uid: "rsc" } })).toEqual({
      uid: "rsc",
    });
  });

  it("decides writability like the legacy UI", () => {
    expect(isAttrWritable({}, "uid")).toBe(true);
    expect(isAttrWritable({ uid: "rscwo" }, "uid")).toBe(true);
    expect(isAttrWritable({ uid: "rsc", objectclass: "rscwo" }, "uid")).toBe(
      false
    );
    // no rights entry for the attribute: objectclass decides
    expect(isAttrWritable({ objectclass: "rscwo" }, "gecos")).toBe(true);
    expect(isAttrWritable({ objectclass: "rsc" }, "gecos")).toBe(false);
    expect(isAttrWritable({ "*": "w", uid: "r" }, "uid")).toBe(true);
  });

  it("computes changed values (trimmed, lists compared by value)", () => {
    const original = { uid: "a", gecos: "", ipasshpubkey: ["k1"] };
    expect(changedValues(original, { ...original })).toEqual({});
    expect(
      changedValues(original, { uid: " a ", gecos: "G ", ipasshpubkey: [] })
    ).toEqual({ gecos: "G", ipasshpubkey: [] });
  });

  it("validates whole numbers", () => {
    expect(isValidUnsignedInt("")).toBe(true);
    expect(isValidUnsignedInt("", false)).toBe(false);
    expect(isValidUnsignedInt(" 42 ")).toBe(true);
    expect(isValidUnsignedInt("-1")).toBe(false);
    expect(isValidUnsignedInt("1.5")).toBe(false);
    expect(isValidUnsignedInt("abc")).toBe(false);
  });

  it("converts certificates between PEM and base64", () => {
    const pem = base64ToPem(CERT_BASE64);
    expect(pem.startsWith("-----BEGIN CERTIFICATE-----\n")).toBe(true);
    expect(pem.split("\n")[1]).toHaveLength(64);
    expect(certificateToBase64(pem)).toBe(CERT_BASE64);
    expect(certificateToBase64("  " + CERT_BASE64 + "\n")).toBe(CERT_BASE64);
    expect(certificateToBase64("not a certificate!")).toBe("");
  });
});

describe("idOverrideUtils", () => {
  it("converts idoverrideuser_show to form data", () => {
    const details = apiToIdOverrideDetails(USER_OVERRIDE, "user");
    expect(details.anchor).toBe("jdoe");
    expect(details.values).toEqual({
      description: "",
      uid: "jdoe_login",
      gecos: "John",
      uidnumber: "7000",
      gidnumber: "",
      loginshell: "/bin/zsh",
      homedirectory: "/home/jdoe",
      ipasshpubkey: [USER_OVERRIDE.ipasshpubkey[0]],
    });
    expect(details.certificates).toEqual([CERT_BASE64]);
    expect(details.sshKeyFingerprints).toEqual(USER_OVERRIDE.sshpubkeyfp);
    expect(details.rights.uid).toBe("rscwo");
  });

  it("converts idoverridegroup_show to form data", () => {
    const details = apiToIdOverrideDetails(
      { ipaanchoruuid: ["admins"], cn: ["adm"], gidnumber: ["5"] },
      "group"
    );
    expect(details.values).toEqual({
      description: "",
      cn: "adm",
      gidnumber: "5",
    });
    expect(details.certificates).toEqual([]);
  });

  it("builds encoded paths and recognizes the Default Trust View", () => {
    expect(idOverridePath("Default Trust View", "a@ad.test", "user")).toBe(
      "/id-views/Default%20Trust%20View/override-users/a%40ad.test"
    );
    expect(idOverridePath("v", "g", "group")).toBe(
      "/id-views/v/override-groups/g"
    );
    expect(idViewOverridesPath("v", "user")).toBe("/id-views/v/override-users");
    expect(isDefaultTrustView("default trust view")).toBe(true);
    expect(isDefaultTrustView("Default Trust View ")).toBe(true);
    expect(isDefaultTrustView("view1")).toBe(false);
  });
});

describe("radiusServersUtils", () => {
  it("drops the secret from the details", () => {
    const details = apiToRadiusServerDetails(RADIUS_SERVER);
    expect(details.cn).toBe("radius1");
    expect(details.values).toEqual({
      description: "Main",
      ipatokenradiusserver: "radius.example.test",
      ipatokenusermapattribute: "",
      ipatokenradiustimeout: "5",
      ipatokenradiusretries: "",
    });
    expect(JSON.stringify(details)).not.toContain("U2VjcmV0");
  });
});

describe("idRangesUtils", () => {
  it("converts idrange_show to form data", () => {
    const details = apiToIdRangeDetails(idRange("ipa-ad-trust"));
    expect(details.rangeTypeRaw).toBe("ipa-ad-trust");
    expect(details.domainSid).toBe("S-1-5-21-1-2-3");
    expect(details.values.ipabaseid).toBe("900000000");
  });

  it("shows the fields of the range type (legacy idrange_policy)", () => {
    expect(idRangeVisibleFields("ipa-local")).toEqual({
      ipabaserid: true,
      ipasecondarybaserid: true,
      ipanttrusteddomainsid: false,
    });
    expect(idRangeVisibleFields("ipa-ad-trust")).toEqual({
      ipabaserid: true,
      ipasecondarybaserid: false,
      ipanttrusteddomainsid: true,
    });
    expect(idRangeVisibleFields("ipa-ad-trust-posix")).toEqual({
      ipabaserid: false,
      ipasecondarybaserid: false,
      ipanttrusteddomainsid: true,
    });
  });

  it("knows which ranges idrange_mod refuses", () => {
    const ad = apiToIdRangeDetails(idRange("ipa-ad-trust"));
    expect(isIdRangeModifiable(ad, "IPA.TEST")).toBe(true);
    expect(
      isIdRangeModifiable(apiToIdRangeDetails(idRange("ipa-local")), "IPA.TEST")
    ).toBe(false);
    expect(
      isIdRangeModifiable({ ...ad, cn: "IPA.TEST_subid_range" }, "IPA.TEST")
    ).toBe(false);
    expect(
      isIdRangeModifiable({ ...ad, rangeTypeRaw: "ipa-local-subid" }, "X")
    ).toBe(false);
  });

  it("computes the effective range", () => {
    expect(effectiveIdRange("1000", "200")).toBe("1000 - 1199");
    expect(effectiveIdRange("1000", "")).toBe("");
    expect(effectiveIdRange("x", "5")).toBe("");
    expect(effectiveIdRange("10", "0")).toBe("");
  });
});
