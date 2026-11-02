import { describe, expect, it } from "vitest";
import { dnsRecordPath, reverseDnsName } from "./dnsNavigation";

describe("DNS record navigation", () => {
  it("uses the longest managed zone, respects label boundaries and apex records", () => {
    expect(
      dnsRecordPath("host.sub.example.test", [
        "example.test.",
        "sub.example.test.",
      ])
    ).toBe("/dns-zones/sub.example.test./dns-records/host");
    expect(dnsRecordPath("example.test.", ["example.test."])).toBe(
      "/dns-zones/example.test./dns-records/%40"
    );
    expect(dnsRecordPath("notexample.test", ["example.test."])).toBeUndefined();
  });
  it("expands IPv6 nibble reverse names including mapped IPv4", () => {
    expect(reverseDnsName("192.0.2.5")).toBe("5.2.0.192.in-addr.arpa.");
    expect(reverseDnsName("2001:db8::1")).toBe(
      "20010db8000000000000000000000001".split("").reverse().join(".") +
        ".ip6.arpa."
    );
    expect(reverseDnsName("::ffff:192.0.2.5")).toBe(
      reverseDnsName("::ffff:c000:205")
    );
    for (const invalid of [
      "999.1.1.1",
      "abc",
      "1::2::3",
      "1:2:3",
      "1:2:3:4:5:6:7:8::",
    ])
      expect(reverseDnsName(invalid)).toBeUndefined();
  });
});
