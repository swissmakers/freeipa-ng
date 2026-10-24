// Unit tests (vitest) of the e2e source adaptation (rewrite-features.mjs).
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { rewriteText, rewriteTree, targetOf } from "./rewrite-features.mjs";

const ng1 = targetOf("ng1.ng.test", "AdminSecret123!");
const rw = (text, path = "x/y.feature", target = ng1) =>
  rewriteText(text, path, target);

describe("targetOf", () => {
  it("derives domain, realm and base DN from the server host", () => {
    expect(ng1).toEqual({
      host: "ng1.ng.test",
      shortHost: "ng1",
      domain: "ng.test",
      realm: "NG.TEST",
      baseDN: "dc=ng,dc=test",
      adminPassword: "AdminSecret123!",
    });
  });

  it("takes an explicit realm and domain", () => {
    const t = targetOf(
      "srv.sub.example.org",
      "pw",
      "EXAMPLE.ORG",
      "example.org"
    );
    expect(t.realm).toBe("EXAMPLE.ORG");
    expect(t.domain).toBe("example.org");
    expect(t.baseDN).toBe("dc=example,dc=org");
    expect(t.shortHost).toBe("srv");
  });

  it("derives the domain from the realm when one is given", () => {
    // ng1: host name outside the IPA domain
    const t = targetOf("ng1.ipa.test", "pw", "NG.TEST");
    expect(t.domain).toBe("ng.test");
    expect(t.baseDN).toBe("dc=ng,dc=test");
    expect(t.host).toBe("ng1.ipa.test");
    expect(
      rewriteText('"dc=ipa,dc=test" "ipa.test" @IPA.TEST', "a.feature", t)
    ).toBe('"dc=ng,dc=test" "ng.test" @NG.TEST');
  });

  it("refuses a short host name", () => {
    expect(() => targetOf("ng1", "pw")).toThrow(/not a FQDN/);
  });
});

describe("rewriteText", () => {
  it("maps the server host names", () => {
    expect(rw('"servers-link-webui.ipa.test"')).toBe(
      '"servers-link-ng1.ng.test"'
    );
    expect(rw('"item-webui1.ipa.test" webui1')).toBe('"item-ng1.ng.test" ng1');
  });

  it("maps the realm, also URL-encoded and in principals", () => {
    expect(rw('"HTTP/webui1.ipa.test@IPA.TEST"')).toBe(
      '"HTTP/ng1.ng.test@NG.TEST"'
    );
    expect(rw("service-vaults/HTTP%252Fwebui1.ipa.test%2540IPA.TEST/v")).toBe(
      "service-vaults/HTTP%252Fng1.ng.test%2540NG.TEST/v"
    );
    expect(rw('realm "IPA.TEST"')).toBe('realm "NG.TEST"');
  });

  it("maps the base DN and the domain, not test host names", () => {
    expect(rw('"cn=users,cn=accounts,dc=ipa,dc=test"')).toBe(
      '"cn=users,cn=accounts,dc=ng,dc=test"'
    );
    expect(rw('Then I should see realm domain "ipa.test"')).toBe(
      'Then I should see realm domain "ng.test"'
    );
    // hosts the suite creates stay below ipa.test
    expect(rw('"myfirstserver.ipa.test" "ad.ipa.test"')).toBe(
      '"myfirstserver.ipa.test" "ad.ipa.test"'
    );
  });

  it("maps the server search text in features only", () => {
    expect(rw('When I search for "webui" in the data table')).toBe(
      'When I search for "ng1" in the data table'
    );
    // a step file's container name fallback is not the server name
    expect(rw('Cypress.env("IPA_CONTAINER") || "webui"', "x/steps.ts")).toBe(
      'Cypress.env("IPA_CONTAINER") || "webui"'
    );
  });

  it("maps the admin password in features", () => {
    expect(rw("      | admin    | Secret123 |")).toBe(
      "      | admin    | AdminSecret123! |"
    );
    expect(rw('I log in as "root" with password "Secret123"')).toBe(
      'I log in as "root" with password "AdminSecret123!"'
    );
    // other users keep their password
    expect(rw('"jdoe" with password "Secret123"')).toBe(
      '"jdoe" with password "Secret123"'
    );
  });

  it("moves the RID base of id_ranges.feature only", () => {
    expect(rw('"30000"', "e2e/id_ranges/id_ranges.feature")).toBe('"300000"');
    expect(rw('"30000"', "e2e/other/other.feature")).toBe('"30000"');
  });

  it("is the identity for the upstream environment", () => {
    const upstream = targetOf("webui.ipa.test", "Secret123");
    const text =
      '"webui.ipa.test" "HTTP/webui.ipa.test@IPA.TEST" "dc=ipa,dc=test" "ipa.test"';
    expect(rewriteText(text, "a.feature", upstream)).toBe(text);
  });
});

describe("rewriteTree", () => {
  it("rewrites .feature and .ts files below the directory", () => {
    const dir = mkdtempSync(join(tmpdir(), "ng-e2e-rewrite-"));
    try {
      mkdirSync(join(dir, "sub"));
      writeFileSync(join(dir, "sub", "a.feature"), 'search for "webui"\n');
      writeFileSync(join(dir, "sub", "a.ts"), '["dc=ipa,dc=test"]\n');
      writeFileSync(join(dir, "sub", "notes.txt"), "dc=ipa,dc=test\n");
      expect(rewriteTree(dir, ng1)).toBe(2);
      expect(readFileSync(join(dir, "sub", "a.feature"), "utf8")).toBe(
        'search for "ng1"\n'
      );
      expect(readFileSync(join(dir, "sub", "a.ts"), "utf8")).toBe(
        '["dc=ng,dc=test"]\n'
      );
      expect(readFileSync(join(dir, "sub", "notes.txt"), "utf8")).toBe(
        "dc=ipa,dc=test\n"
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
