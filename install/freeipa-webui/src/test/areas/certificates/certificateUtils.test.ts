import { describe, expect, it } from "vitest";
import {
  activeFilterOptions,
  buildCertFindOptions,
  certificateBase64,
  certificateUrl,
  commonNameOf,
  compareDecimal,
  emptyFilters,
  filterErrors,
  filtersFromParams,
  filtersToParams,
  formatIpaDate,
  hexToDecimal,
  isValidCsrInput,
  isValidDateInput,
  isValidSerialInput,
  normalizeCsr,
  parseCertificateSummary,
  parseIpaDate,
  revocationReasonKey,
  serialOf,
  splitList,
  toPem,
  withoutFilter,
} from "src/utils/certificateUtils";
import { CA_CERT, CSR_PEM, SERVER_CERT } from "./fixtures";

describe("serial numbers", () => {
  it("converts 128 bit hex serial numbers exactly (no float rounding)", () => {
    expect(hexToDecimal("0x6D193EDA55873B8B74384F2B7959CD01")).toBe(
      "145016933769623767362976863991069527297"
    );
    expect(hexToDecimal("0x7215782afc48519dedbd082264515173")).toBe(
      "151643467048322555249732198028150919539"
    );
    expect(hexToDecimal("ff")).toBe("255");
    expect(hexToDecimal("0x0")).toBe("0");
    expect(hexToDecimal("0x10000000")).toBe("268435456");
    expect(hexToDecimal("nothex")).toBe("");
  });

  it("prefers serial_number_hex over the imprecise JSON number", () => {
    expect(
      serialOf({
        serial_number: Number("151643467048322555249732198028150919539"),
        serial_number_hex: "0x7215782afc48519dedbd082264515173",
      })
    ).toBe("151643467048322555249732198028150919539");
    expect(serialOf({ serial_number: "42" })).toBe("42");
    expect(serialOf({ serial_number: 42 })).toBe("42");
  });

  it("validates and orders serial numbers", () => {
    expect(isValidSerialInput("12345")).toBe(true);
    expect(isValidSerialInput("0x1F")).toBe(true);
    expect(isValidSerialInput("1F")).toBe(false);
    expect(isValidSerialInput("-1")).toBe(false);
    expect(compareDecimal("9", "10")).toBeLessThan(0);
    expect(
      compareDecimal("151643467048322555249732198028150919539", "2")
    ).toBeGreaterThan(0);
    expect(compareDecimal("2", "10")).toBeLessThan(0);
    expect(compareDecimal("007", "7")).toBe(0);
  });
});

describe("dates", () => {
  it("parses the certificate dates of IPA", () => {
    expect(parseIpaDate("Fri Oct 23 00:49:44 2026 UTC")?.toISOString()).toBe(
      "2026-10-23T00:49:44.000Z"
    );
    expect(parseIpaDate("Mon Oct  2 05:47:54 2028 UTC")?.toISOString()).toBe(
      "2028-10-02T05:47:54.000Z"
    );
    expect(parseIpaDate("garbage")).toBeUndefined();
  });

  it("formats them for the UI language in UTC", () => {
    expect(formatIpaDate("Fri Oct 23 00:49:44 2026 UTC", "en")).toMatch(
      /Oct.*23.*2026.*00:49 UTC$/
    );
    expect(formatIpaDate("Fri Oct 23 00:49:44 2026 UTC", "de")).toMatch(
      /23.*Okt.*2026.*00:49 UTC$/
    );
    expect(formatIpaDate("not a date", "en")).toBe("not a date");
  });

  it("validates date filters", () => {
    expect(isValidDateInput("2026-02-28")).toBe(true);
    expect(isValidDateInput("2026-02-30")).toBe(false);
    expect(isValidDateInput("26-02-28")).toBe(false);
  });
});

describe("PEM and DER", () => {
  it("formats base64 DER as PEM and back", () => {
    const pem = toPem(SERVER_CERT);
    expect(pem.startsWith("-----BEGIN CERTIFICATE-----\nMIIEDDCC")).toBe(true);
    expect(pem.endsWith("\n-----END CERTIFICATE-----")).toBe(true);
    expect(pem.split("\n").every((line) => line.length <= 64)).toBe(true);
    expect(certificateBase64(pem)).toBe(SERVER_CERT);
    expect(toPem(pem)).toBe(pem);
  });

  it("normalises and validates CSRs like the legacy dialog", () => {
    expect(isValidCsrInput(CSR_PEM)).toBe(true);
    expect(normalizeCsr("  " + CSR_PEM + "\n")).toBe(CSR_PEM);
    const base64 = CSR_PEM.split("\n").slice(1, -1).join("");
    expect(isValidCsrInput(base64)).toBe(true);
    expect(normalizeCsr(base64)).toBe(CSR_PEM);
    expect(
      isValidCsrInput(
        CSR_PEM.replace(/CERTIFICATE REQUEST/g, "NEW CERTIFICATE REQUEST")
      )
    ).toBe(true);
    expect(isValidCsrInput("hello world!")).toBe(false);
    expect(isValidCsrInput("")).toBe(false);
  });

  it("reads subject, issuer, serial and validity from DER", () => {
    expect(parseCertificateSummary(SERVER_CERT)).toEqual({
      subject: "CN=webui1.ipa.test,O=IPA.TEST",
      issuer: "CN=Certificate Authority,O=IPA.TEST",
      serialNumberHex: "0x6D193EDA55873B8B74384F2B7959CD01",
      notBefore: new Date("2026-10-23T00:50:16Z"),
      notAfter: new Date("2028-10-12T00:50:16Z"),
    });
    expect(parseCertificateSummary(CA_CERT)?.subject).toBe(
      "CN=Certificate Authority,O=IPA.TEST"
    );
    expect(parseCertificateSummary(CA_CERT)?.notAfter).toEqual(
      new Date("2046-10-23T00:49:44Z")
    );
    expect(parseCertificateSummary("AAAA")).toBeUndefined();
  });

  it("extracts the common name of a DN", () => {
    expect(commonNameOf("CN=webui1.ipa.test,O=IPA.TEST")).toBe(
      "webui1.ipa.test"
    );
    expect(commonNameOf("O=X,CN=a\\,b")).toBe("a,b");
    expect(commonNameOf(undefined)).toBe("");
  });
});

describe("search filters", () => {
  it("round-trips all cert_find options through the URL", () => {
    const filters = emptyFilters();
    Object.assign(filters, {
      subject: "web",
      exactly: true,
      issuer: "CN=Certificate Authority,O=IPA.TEST",
      cacn: "sub",
      status: "REVOKED",
      revocation_reason: "6",
      min_serial_number: "1",
      max_serial_number: "0xff",
      validnotbefore_from: "2026-01-01",
      validnotbefore_to: "2026-01-02",
      validnotafter_from: "2026-01-03",
      validnotafter_to: "2026-01-04",
      issuedon_from: "2026-01-05",
      issuedon_to: "2026-01-06",
      revokedon_from: "2026-01-07",
      revokedon_to: "2026-01-08",
      user: ["alice", "bob"],
      no_user: ["eve"],
      host: ["h1.ipa.test"],
      no_host: ["h2.ipa.test"],
      service: ["HTTP/h1.ipa.test@IPA.TEST"],
      no_service: ["ldap/h1.ipa.test@IPA.TEST"],
      certificate: toPem(SERVER_CERT),
      sizelimit: "0",
      timelimit: "30",
    });
    const params = filtersToParams(filters, new URLSearchParams("p=3&size=20"));
    expect(params.get("p")).toBeNull();
    expect(params.get("size")).toBe("20");
    expect(params.getAll("user")).toEqual(["alice", "bob"]);
    expect(filtersFromParams(params)).toEqual(filters);

    expect(buildCertFindOptions(filters, 100)).toEqual({
      subject: "web",
      exactly: true,
      issuer: "CN=Certificate Authority,O=IPA.TEST",
      cacn: "sub",
      status: "REVOKED",
      revocation_reason: 6,
      min_serial_number: "1",
      max_serial_number: "0xff",
      validnotbefore_from: "2026-01-01Z",
      validnotbefore_to: "2026-01-02Z",
      validnotafter_from: "2026-01-03Z",
      validnotafter_to: "2026-01-04Z",
      issuedon_from: "2026-01-05Z",
      issuedon_to: "2026-01-06Z",
      revokedon_from: "2026-01-07Z",
      revokedon_to: "2026-01-08Z",
      user: ["alice", "bob"],
      no_user: ["eve"],
      host: ["h1.ipa.test"],
      no_host: ["h2.ipa.test"],
      service: ["HTTP/h1.ipa.test@IPA.TEST"],
      no_service: ["ldap/h1.ipa.test@IPA.TEST"],
      certificate: SERVER_CERT,
      sizelimit: 0,
      timelimit: 30,
    });
  });

  it("uses the configured size limit by default and skips invalid values", () => {
    const filters = emptyFilters();
    expect(buildCertFindOptions(filters, 100)).toEqual({ sizelimit: 100 });
    Object.assign(filters, {
      exactly: true, // without subject
      min_serial_number: "abc",
      issuedon_from: "2026-13-01",
      sizelimit: "x",
    });
    expect(buildCertFindOptions(filters, 50)).toEqual({ sizelimit: 50 });
    expect(filterErrors(filters)).toEqual({
      min_serial_number: "serial",
      issuedon_from: "date",
      sizelimit: "number",
    });
    expect(filterErrors(emptyFilters())).toEqual({});
  });

  it("lists active filters and removes single ones", () => {
    const filters = {
      ...emptyFilters(),
      subject: "web",
      exactly: true,
      status: "VALID",
      host: ["a"],
    };
    expect(activeFilterOptions(filters)).toEqual([
      "subject",
      "exactly",
      "status",
      "host",
    ]);
    expect(activeFilterOptions(withoutFilter(filters, "subject"))).toEqual([
      "status",
      "host",
    ]);
    expect(withoutFilter(filters, "host").host).toEqual([]);
    expect(filters.host).toEqual(["a"]);
  });

  it("splits owner lists", () => {
    expect(splitList(" a, b  c,,")).toEqual(["a", "b", "c"]);
  });
});

describe("misc", () => {
  it("maps CRL reason codes", () => {
    expect(revocationReasonKey(6)).toBe("certificateHold");
    expect(revocationReasonKey(7)).toBeUndefined();
    expect(revocationReasonKey(undefined)).toBeUndefined();
  });

  it("builds details URLs with the issuing CA", () => {
    expect(certificateUrl("42", "sub ca")).toBe(
      "/certificates/42?cacn=sub%20ca"
    );
    expect(certificateUrl("42")).toBe("/certificates/42");
  });
});
