import { describe, expect, it } from "vitest";
import {
  apiToCertificateAuthority,
  apiToCertProfile,
  canWrite,
  derToPem,
  isMainCa,
  isValidProfileId,
  parseCertificate,
  profileConfigText,
  safeFileName,
  sha256Fingerprint,
  updateSelection,
} from "src/utils/casProfilesUtils";
import { asBytes, IPA_CA_CERT, TEST_CERT } from "./fixtures";

describe("casProfilesUtils", () => {
  it("recognises the IPA CA case-insensitively", () => {
    expect(isMainCa("ipa")).toBe(true);
    expect(isMainCa("IPA")).toBe(true);
    expect(isMainCa("ipa-sub")).toBe(false);
  });

  it("validates profile IDs like the certprofile plugin", () => {
    expect(isValidProfileId("caIPAserviceCert")).toBe(true);
    expect(isValidProfileId("a_1")).toBe(true);
    expect(isValidProfileId("1abc")).toBe(false);
    expect(isValidProfileId("bad id")).toBe(false);
    expect(isValidProfileId("bad-id")).toBe(false);
    expect(isValidProfileId("")).toBe(false);
  });

  it("decodes the raw profile configuration (bytes or text)", () => {
    const text = "desc=Zürich profile\nprofileId=x\n";
    expect(profileConfigText(asBytes(text))).toBe(text);
    expect(profileConfigText(text)).toBe(text);
    expect(profileConfigText(undefined)).toBe("");
  });

  it("formats PEM with 64 character lines", () => {
    const pem = derToPem(IPA_CA_CERT);
    const lines = pem.trim().split("\n");
    expect(lines[0]).toBe("-----BEGIN CERTIFICATE-----");
    expect(lines[lines.length - 1]).toBe("-----END CERTIFICATE-----");
    expect(lines.slice(1, -2).every((l) => l.length === 64)).toBe(true);
    expect(lines.slice(1, -1).join("")).toBe(IPA_CA_CERT);
  });

  it("maps ca_show entries, including bytes of the chain", () => {
    const ca = apiToCertificateAuthority({
      cn: ["sub"],
      description: ["Sub CA"],
      ipacaid: ["id-1"],
      ipacasubjectdn: ["CN=Sub,O=IPA.TEST"],
      ipacaissuerdn: ["CN=Certificate Authority,O=IPA.TEST"],
      ipacarandomserialnumberversion: ["3"],
      certificate: TEST_CERT,
      certificate_chain: [
        { __base64__: TEST_CERT },
        { __base64__: IPA_CA_CERT },
      ],
    });
    expect(ca.cn).toBe("sub");
    expect(ca.ipacarandomserialnumberversion).toBe("3");
    expect(ca.certificate).toBe(TEST_CERT);
    expect(ca.certificateChain).toEqual([TEST_CERT, IPA_CA_CERT]);
    const minimal = apiToCertificateAuthority({ cn: ["x"] });
    expect(minimal.description).toBe("");
    expect(minimal.certificate).toBeUndefined();
    expect(minimal.certificateChain).toEqual([]);
  });

  it("maps certprofile entries with the store flag", () => {
    expect(
      apiToCertProfile({ cn: ["p"], ipacertprofilestoreissued: [false] })
        .ipacertprofilestoreissued
    ).toBe(false);
    expect(
      apiToCertProfile({ cn: ["p"], ipacertprofilestoreissued: ["TRUE"] })
        .ipacertprofilestoreissued
    ).toBe(true);
  });

  it("reads write rights from attributelevelrights", () => {
    expect(canWrite(undefined, "description")).toBe(true);
    expect(canWrite({ description: "rscwo" }, "description")).toBe(true);
    expect(canWrite({ description: "rsc" }, "description")).toBe(false);
    expect(canWrite({ objectclass: "rscwo" }, "description")).toBe(true);
    expect(canWrite({ objectclass: "rsc" }, "description")).toBe(false);
  });

  it("parses the IPA CA certificate (UTCTime, PrintableString/UTF8)", () => {
    const summary = parseCertificate(IPA_CA_CERT);
    expect(summary).toEqual({
      subject: "CN=Certificate Authority,O=IPA.TEST",
      issuer: "CN=Certificate Authority,O=IPA.TEST",
      serialNumber: "72:15:78:2A:FC:48:51:9D:ED:BD:08:22:64:51:51:73",
      notBefore: new Date(Date.UTC(2026, 9, 23, 0, 49, 44)),
      notAfter: new Date(Date.UTC(2046, 9, 23, 0, 49, 44)),
    });
  });

  it("parses multi-valued RDNs, UTF-8 values and GeneralizedTime", () => {
    const summary = parseCertificate(TEST_CERT);
    expect(summary?.subject).toBe(
      "CN=Sub CA+UID=sub1,O=Zürich Labs,DC=ipa,DC=test"
    );
    expect(summary?.serialNumber).toBe("AB:CD:EF");
    expect(summary?.notBefore).toEqual(new Date(Date.UTC(2051, 0, 2, 3, 4, 5)));
    expect(summary?.notAfter).toEqual(new Date(Date.UTC(2061, 0, 2, 3, 4, 5)));
  });

  it("returns undefined for data that is not a certificate", () => {
    expect(parseCertificate("bm90IGEgY2VydGlmaWNhdGU=")).toBeUndefined();
    expect(parseCertificate("%%%")).toBeUndefined();
  });

  it("computes the SHA-256 fingerprint like openssl", async () => {
    expect(await sha256Fingerprint(IPA_CA_CERT)).toBe(
      "86:BB:82:38:23:9B:68:F5:02:A6:4A:2F:54:BE:86:95:71:81:57:83:6F:E9:BF:38:24:02:A7:A2:ED:7E:23:0C"
    );
  });

  it("builds safe file names", () => {
    expect(safeFileName("caIPAserviceCert")).toBe("caIPAserviceCert");
    expect(safeFileName("my ca/1")).toBe("my_ca_1");
  });

  it("adds to and removes from a selection", () => {
    expect(updateSelection(["a"], ["a", "b"], true)).toEqual(["a", "b"]);
    expect(updateSelection(["a", "b", "c"], ["a", "c"], false)).toEqual(["b"]);
  });
});
