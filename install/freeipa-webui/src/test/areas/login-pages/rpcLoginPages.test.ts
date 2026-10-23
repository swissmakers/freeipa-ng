/**
 * Form endpoints of the login pages (src/services/rpcLoginPages.ts): the
 * request bodies and the result headers of ipaserver/rpcserver.py and
 * install/migration/migration.py.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  certificateLogin,
  changePassword,
  decodeHtmlEntities,
  isSessionRefusedError,
  migratePassword,
  parseUnauthorizedMessage,
  passwordLoginWithReason,
  syncOtpToken,
} from "src/services/rpcLoginPages";

afterEach(() => vi.restoreAllMocks());

/** Replace fetch; returns the requests it received. */
const answer = (
  headers: Record<string, string> = {},
  status = 200,
  body = ""
) => {
  const requests: { url: string; method: string; body: string }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request =
      input instanceof Request ? input : new Request(String(input), init);
    requests.push({
      url: request.url,
      method: request.method,
      body: await request.text(),
    });
    return new Response(body, { status, headers });
  });
  return requests;
};

describe("syncOtpToken", () => {
  it("sends the token ID when given (it was dropped before)", async () => {
    const requests = answer({ "X-IPA-TokenSync-Result": "ok" });
    const outcome = await syncOtpToken({
      user: "jdoe",
      password: "pw",
      firstCode: "111111",
      secondCode: "222222",
      token: " token-1 ",
    });
    expect(outcome).toEqual({ result: "ok", status: 200 });
    const form = new URLSearchParams(requests[0].body);
    expect(requests[0].url).toMatch(/\/ipa\/session\/sync_token$/);
    expect(form.get("token")).toBe("token-1");
    expect(form.get("first_code")).toBe("111111");
    expect(form.get("second_code")).toBe("222222");
  });

  it("omits an empty token and maps unknown results to error", async () => {
    const requests = answer({});
    const outcome = await syncOtpToken({
      user: "jdoe",
      password: "pw",
      firstCode: "1",
      secondCode: "2",
      token: "",
    });
    expect(new URLSearchParams(requests[0].body).has("token")).toBe(false);
    expect(outcome.result).toBe("error");
  });

  it("reports an unreachable server as status 0", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("offline"));
    expect(
      await syncOtpToken({
        user: "u",
        password: "p",
        firstCode: "1",
        secondCode: "2",
      })
    ).toEqual({ result: "error", status: 0 });
  });
});

describe("changePassword", () => {
  it("decodes the password policy error of the server", async () => {
    answer({
      "X-IPA-Pwchange-Result": "policy-error",
      "X-IPA-Pwchange-Policy-Error": "too &quot;short&quot; &amp; &#x41;",
    });
    expect(
      await changePassword({
        user: "jdoe",
        oldPassword: "old",
        newPassword: "new",
      })
    ).toEqual({
      result: "policy-error",
      status: 200,
      policyError: 'too "short" & A',
    });
  });

  it("sends the OTP only when given", async () => {
    const requests = answer({ "X-IPA-Pwchange-Result": "ok" });
    await changePassword({ user: "u", oldPassword: "o", newPassword: "n" });
    await changePassword({
      user: "u",
      oldPassword: "o",
      newPassword: "n",
      otp: "123456",
    });
    expect(new URLSearchParams(requests[0].body).has("otp")).toBe(false);
    expect(new URLSearchParams(requests[1].body).get("otp")).toBe("123456");
  });
});

describe("migratePassword and certificateLogin", () => {
  it("maps the migration result header", async () => {
    answer({ "X-IPA-Migrate-Result": "migration-error" });
    expect(await migratePassword("u", "p")).toEqual({
      result: "migration-error",
      status: 200,
    });
  });

  it("passes the optional user name of a certificate login", async () => {
    const requests = answer({}, 200);
    expect(await certificateLogin("jdoe")).toEqual({ ok: true, status: 200 });
    expect(requests[0].url).toMatch(
      /\/ipa\/session\/login_x509\?username=jdoe$/
    );
    expect(requests[0].method).toBe("GET");
  });
});

describe("decodeHtmlEntities", () => {
  it("keeps unknown entities", () => {
    expect(decodeHtmlEntities("&lt;b&gt; &nbsp; &#65;")).toBe("<b> &nbsp; A");
  });
});

describe("refused sessions (rpcserver.py 401 page)", () => {
  const page = (message: string) =>
    `<html>\n<head>\n<title>401 Unauthorized</title>\n</head>\n<body>\n<h1>Invalid Authentication</h1>\n<p>\n<strong>${message}</strong>\n</p>\n</body>\n</html>`;

  it("reads the server message", () => {
    expect(
      parseUnauthorizedMessage(
        page("kinit: Password &quot;x&quot; incorrect\n")
      )
    ).toBe('kinit: Password "x" incorrect');
    expect(parseUnauthorizedMessage(page(""))).toBeUndefined();
    // Apache's own 401 page (ErrorDocument) is not a refusal
    expect(
      parseUnauthorizedMessage("<html><title>Identity Management</title>")
    ).toBeUndefined();
  });

  it("tells a refused session from a missing one", () => {
    const refused = {
      status: "PARSING_ERROR",
      originalStatus: 401,
      data: page("Account inactivated."),
      error: "SyntaxError",
    };
    const challenge = {
      status: "PARSING_ERROR",
      originalStatus: 401,
      data: "<!DOCTYPE html><html><head><title>Identity Management</title>",
      error: "SyntaxError",
    };
    expect(isSessionRefusedError(refused)).toBe(true);
    expect(isSessionRefusedError(challenge)).toBe(false);
    expect(isSessionRefusedError({ status: 401, data: null })).toBe(false);
    expect(isSessionRefusedError({ ...refused, originalStatus: 500 })).toBe(
      false
    );
    expect(isSessionRefusedError(undefined)).toBe(false);
  });
});

describe("passwordLoginWithReason", () => {
  // rpcserver.py 401 page as returned by webui1 (FreeIPA 4.13.4)
  const page = (message: string) =>
    `<html>\n<head>\n<title>401 Unauthorized</title>\n</head>\n<body>\n<h1>Invalid Authentication</h1>\n<p>\n<strong>${message}\n</strong>\n</p>\n</body>\n</html>`;

  it("recognizes the expired password of an OTP user", async () => {
    const requests = answer(
      { "X-IPA-Rejection-Reason": "invalid-password" },
      401,
      page("kinit: Password has expired while getting initial credentials")
    );
    expect(await passwordLoginWithReason("otpuser", "Secret123123456")).toEqual(
      { ok: false, status: 401, reason: "password-expired" }
    );
    expect(requests[0].url).toMatch(/\/ipa\/session\/login_password$/);
    expect(new URLSearchParams(requests[0].body).get("password")).toBe(
      "Secret123123456"
    );
  });

  it("keeps the other rejection reasons", async () => {
    answer(
      { "X-IPA-Rejection-Reason": "invalid-password" },
      401,
      page("kinit: Password incorrect while getting initial credentials")
    );
    expect((await passwordLoginWithReason("u", "p")).reason).toBe(
      "invalid-password"
    );
    answer({ "X-IPA-Rejection-Reason": "user-locked" }, 401);
    expect((await passwordLoginWithReason("u", "p")).reason).toBe(
      "user-locked"
    );
    answer({}, 200);
    expect(await passwordLoginWithReason("u", "p")).toEqual({
      ok: true,
      status: 200,
    });
  });
});
