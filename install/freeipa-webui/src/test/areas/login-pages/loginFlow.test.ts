/**
 * Router state passed between the login pages
 * (src/components/LoginPages/loginFlow.ts).
 */
import { describe, expect, it } from "vitest";
import {
  completionFailureMessage,
  readLoginPagesState,
  readResetPasswordState,
} from "src/components/LoginPages/loginFlow";

describe("readLoginPagesState", () => {
  it("keeps only known notices and in-app return paths", () => {
    expect(
      readLoginPagesState({
        username: "jdoe",
        notice: "otpSynced",
        from: "/hosts/web.ipa.test?tab=settings",
      })
    ).toEqual({
      username: "jdoe",
      notice: "otpSynced",
      from: "/hosts/web.ipa.test?tab=settings",
    });
    expect(
      readLoginPagesState({ notice: "hacked", from: "//evil.test/" })
    ).toEqual({ username: undefined, notice: undefined, from: undefined });
    expect(readLoginPagesState({ from: "/\\evil.test" }).from).toBeUndefined();
    expect(readLoginPagesState({ from: "https://evil.test/" }).from).toBe(
      undefined
    );
    expect(readLoginPagesState(null)).toEqual({});
  });
});

describe("readResetPasswordState", () => {
  it("never trusts anything but a user name and the expired flag", () => {
    expect(
      readResetPasswordState({
        username: "jdoe",
        expired: true,
        password: "x",
      })
    ).toEqual({ username: "jdoe", expired: true });
    expect(readResetPasswordState({ expired: "yes" })).toEqual({
      username: undefined,
      expired: false,
    });
  });
});

describe("completionFailureMessage", () => {
  it("explains a refused session, else the data could not be loaded", () => {
    expect(
      completionFailureMessage({
        ok: false,
        refusal: { rejection: "account-disabled", message: "inactivated" },
      })
    ).toEqual({ key: "login.errors.accountDisabled", detail: "inactivated" });
    expect(
      completionFailureMessage({ ok: false, refusal: { rejection: "denied" } })
    ).toEqual({ key: "login.errors.sessionDenied", detail: undefined });
    expect(completionFailureMessage({ ok: false })).toEqual({
      key: "login.errors.metadata",
    });
  });
});
