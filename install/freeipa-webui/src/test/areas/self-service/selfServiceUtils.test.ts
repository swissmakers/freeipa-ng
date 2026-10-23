/**
 * Helpers of the self-service pages (src/utils/selfServiceUtils.ts).
 */
import { describe, expect, it } from "vitest";
import {
  apiToSelfServiceUserRow,
  canWrite,
  isOwnUser,
  isPasswordExpiryDue,
  membershipsOf,
  membershipTabOf,
  passwordExpiresInDays,
} from "src/utils/selfServiceUtils";

const NOW = new Date(Date.UTC(2026, 9, 23, 12, 0, 0));

describe("passwordExpiresInDays", () => {
  it("counts whole days like the legacy header notice", () => {
    expect(passwordExpiresInDays("20261025180000Z", NOW)).toBe(2);
    expect(passwordExpiresInDays("20261023180000Z", NOW)).toBe(0);
    expect(passwordExpiresInDays("20261022180000Z", NOW)).toBe(-1);
  });

  it("reads IPA datetimes, arrays and Dates", () => {
    expect(
      passwordExpiresInDays([{ __datetime__: "20261102120000Z" }], NOW)
    ).toBe(10);
    expect(
      passwordExpiresInDays(new Date(Date.UTC(2026, 9, 24, 12, 0, 0)), NOW)
    ).toBe(1);
  });

  it("is undefined when the password does not expire", () => {
    expect(passwordExpiresInDays(undefined, NOW)).toBeUndefined();
    expect(passwordExpiresInDays(null, NOW)).toBeUndefined();
    expect(passwordExpiresInDays([], NOW)).toBeUndefined();
    expect(passwordExpiresInDays("garbage", NOW)).toBeUndefined();
    expect(passwordExpiresInDays(new Date("x"), NOW)).toBeUndefined();
  });
});

describe("isPasswordExpiryDue", () => {
  it("is due within ipapwdexpadvnotify days", () => {
    expect(isPasswordExpiryDue(4, ["4"])).toBe(true);
    expect(isPasswordExpiryDue(5, ["4"])).toBe(false);
    expect(isPasswordExpiryDue(-1, "4")).toBe(true);
    expect(isPasswordExpiryDue(0, undefined)).toBe(true);
    expect(isPasswordExpiryDue(1, undefined)).toBe(false);
    expect(isPasswordExpiryDue(undefined, ["4"])).toBe(false);
  });
});

describe("rights and identity", () => {
  it("needs 'w' in the attributelevelrights", () => {
    const rights = { loginshell: "rscwo", uid: "rsc", userpassword: "swo" };
    expect(canWrite(rights, "loginshell")).toBe(true);
    expect(canWrite(rights, "LoginShell")).toBe(true);
    expect(canWrite(rights, "uid")).toBe(false);
    expect(canWrite(rights, "userpassword")).toBe(true);
    expect(canWrite(rights, "mail")).toBe(false);
    expect(canWrite(undefined, "loginshell")).toBe(false);
  });

  it("knows the own user", () => {
    const identity = { kind: "user", pkey: "jdoe" };
    expect(isOwnUser(identity, "jdoe")).toBe(true);
    expect(isOwnUser(identity, "admin")).toBe(false);
    expect(isOwnUser({ kind: "aduser", pkey: "jdoe" }, "jdoe")).toBe(false);
    expect(isOwnUser(null, "jdoe")).toBe(false);
  });
});

describe("users search and memberships", () => {
  it("maps a user_show entry to a search row", () => {
    expect(
      apiToSelfServiceUserRow({
        uid: ["jdoe"],
        givenname: ["John"],
        sn: ["Doe"],
        nsaccountlock: false,
        uidnumber: ["1000"],
        mail: ["a@ipa.test", "b@ipa.test"],
        telephonenumber: [],
      })
    ).toEqual({
      uid: "jdoe",
      givenname: "John",
      sn: "Doe",
      disabled: false,
      uidnumber: "1000",
      mail: "a@ipa.test, b@ipa.test",
      telephonenumber: "",
      title: "",
    });
    expect(
      apiToSelfServiceUserRow({ uid: ["x"], nsaccountlock: ["TRUE"] }).disabled
    ).toBe(true);
  });

  it("splits direct and indirect memberships, sorted", () => {
    const memberships = membershipsOf({
      memberof_group: ["ipausers", "devs"],
      memberofindirect_group: ["eng"],
      memberof_role: "helpdesk",
    });
    expect(memberships.group).toEqual({
      direct: ["devs", "ipausers"],
      indirect: ["eng"],
    });
    expect(memberships.role.direct).toEqual(["helpdesk"]);
    expect(memberships.sudorule).toEqual({ direct: [], indirect: [] });
  });

  it("maps the route segment to a tab", () => {
    expect(membershipTabOf("netgroup")).toBe("netgroup");
    expect(membershipTabOf("subid")).toBe("subid");
    expect(membershipTabOf(undefined)).toBe("group");
    expect(membershipTabOf("bogus")).toBe("group");
  });
});
