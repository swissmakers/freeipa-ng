/**
 * Endpoints of the pages outside the application (login-pages area): the
 * session form endpoints of ipaserver/rpcserver.py and the password
 * migration script (install/migration/migration.py).
 *
 * None of them is JSON-RPC: they take an urlencoded form and report the
 * outcome in a response header (the HTML body is for humans only), so they
 * use plain `fetch` like src/services/session/login.ts (password and
 * Kerberos login live there and are shared with the session dialog).
 *
 * | Endpoint                          | Result header            |
 * | --------------------------------- | ------------------------ |
 * | POST /ipa/session/change_password | X-IPA-Pwchange-Result (+ X-IPA-Pwchange-Policy-Error) |
 * | POST /ipa/session/sync_token      | X-IPA-TokenSync-Result   |
 * | GET  /ipa/session/login_x509      | HTTP status (200 = ok)   |
 * | POST /ipa/migration/migration.py  | X-IPA-Migrate-Result     |
 * | POST /ipa/session/login_password  | X-IPA-Rejection-Reason (`passwordLoginWithReason`, see there) |
 *
 * The one JSON-RPC endpoint (`loginPagesSessionCheck`, through the RTK
 * Query api) reads why the server refuses the session of an identity that
 * the KDC authenticated: HTTP 401 with X-IPA-Rejection-Reason "denied" or
 * "account disabled" (rpcserver.py jsonserver_session).
 */
import type { FetchBaseQueryMeta } from "@reduxjs/toolkit/query/react";
import { api, getCommand } from "./rpc";
import { getHttpStatus } from "./rpcErrors";
import type { LoginRejectionReason } from "./session/login";

const CHANGE_PASSWORD_PATH = "/ipa/session/change_password";
const SYNC_TOKEN_PATH = "/ipa/session/sync_token";
const CERTIFICATE_LOGIN_PATH = "/ipa/session/login_x509";
const MIGRATION_PATH = "/ipa/migration/migration.py";
const PASSWORD_LOGIN_PATH = "/ipa/session/login_password";

const FORM_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=UTF-8";

const absolute = (path: string) =>
  typeof window !== "undefined" && window.location?.origin
    ? window.location.origin + path
    : path;

/** POST an urlencoded form; `null` when the server cannot be reached. */
const postForm = async (
  path: string,
  form: Record<string, string>
): Promise<Response | null> => {
  try {
    return await fetch(absolute(path), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": FORM_CONTENT_TYPE },
      body: new URLSearchParams(form).toString(),
    });
  } catch {
    return null;
  }
};

/**
 * The server HTML-escapes the policy error before it puts it into the
 * X-IPA-Pwchange-Policy-Error header (rpcserver.py `escape(str(e))`).
 */
export const decodeHtmlEntities = (text: string): string =>
  text.replace(
    /&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi,
    (entity, code: string) => {
      const lower = code.toLowerCase();
      if (lower.startsWith("#x")) {
        return String.fromCodePoint(parseInt(lower.slice(2), 16));
      }
      if (lower.startsWith("#")) {
        return String.fromCodePoint(parseInt(lower.slice(1), 10));
      }
      const named: Record<string, string> = {
        amp: "&",
        lt: "<",
        gt: ">",
        quot: '"',
        apos: "'",
      };
      return named[lower] ?? entity;
    }
  );

// ---------------------------------------------------------------------------
// Password change (expired password, "Reset password" page)
// ---------------------------------------------------------------------------

type PasswordChangeResult =
  | "ok"
  | "invalid-password"
  | "policy-error"
  | "error";

interface PasswordChangeOutcome {
  result: PasswordChangeResult;
  /** Server text of a rejected password (policy-error), already decoded. */
  policyError?: string;
  /** HTTP status, 0 when the server could not be reached. */
  status: number;
}

interface PasswordChangeRequest {
  user: string;
  oldPassword: string;
  newPassword: string;
  /** One-time password of an OTP user (optional). */
  otp?: string;
}

const PASSWORD_CHANGE_RESULTS: PasswordChangeResult[] = [
  "ok",
  "invalid-password",
  "policy-error",
];

export const changePassword = async ({
  user,
  oldPassword,
  newPassword,
  otp,
}: PasswordChangeRequest): Promise<PasswordChangeOutcome> => {
  const form: Record<string, string> = {
    user,
    old_password: oldPassword,
    new_password: newPassword,
  };
  if (otp) form.otp = otp;

  const response = await postForm(CHANGE_PASSWORD_PATH, form);
  if (!response) return { result: "error", status: 0 };

  const header = response.headers.get("X-IPA-Pwchange-Result") ?? "";
  const result = PASSWORD_CHANGE_RESULTS.includes(
    header as PasswordChangeResult
  )
    ? (header as PasswordChangeResult)
    : "error";
  const policyHeader = response.headers.get("X-IPA-Pwchange-Policy-Error");
  return {
    result,
    status: response.status,
    policyError:
      result === "policy-error" && policyHeader
        ? decodeHtmlEntities(policyHeader)
        : undefined,
  };
};

// ---------------------------------------------------------------------------
// OTP token synchronization
// ---------------------------------------------------------------------------

type TokenSyncResult = "ok" | "invalid-credentials" | "error";

interface TokenSyncRequest {
  user: string;
  password: string;
  firstCode: string;
  secondCode: string;
  /** Unique ID (or DN) of the token; without it all tokens are tried. */
  token?: string;
}

export const syncOtpToken = async ({
  user,
  password,
  firstCode,
  secondCode,
  token,
}: TokenSyncRequest): Promise<{ result: TokenSyncResult; status: number }> => {
  const form: Record<string, string> = {
    user,
    password,
    first_code: firstCode,
    second_code: secondCode,
  };
  const tokenId = token?.trim();
  if (tokenId) form.token = tokenId;

  const response = await postForm(SYNC_TOKEN_PATH, form);
  if (!response) return { result: "error", status: 0 };
  const header = response.headers.get("X-IPA-TokenSync-Result");
  const result: TokenSyncResult =
    header === "ok" || header === "invalid-credentials" ? header : "error";
  return { result, status: response.status };
};

// ---------------------------------------------------------------------------
// Certificate (smart card) login
// ---------------------------------------------------------------------------

/**
 * TLS client certificate login (Apache maps the certificate to a user; the
 * optional user name picks one of several matching users).
 */
export const certificateLogin = async (
  username: string
): Promise<{ ok: boolean; status: number }> => {
  const query = new URLSearchParams({ username }).toString();
  try {
    const response = await fetch(
      absolute(`${CERTIFICATE_LOGIN_PATH}?${query}`),
      {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
      }
    );
    return { ok: response.status === 200, status: response.status };
  } catch {
    return { ok: false, status: 0 };
  }
};

// ---------------------------------------------------------------------------
// Password migration (users migrated with `ipa migrate-ds`)
// ---------------------------------------------------------------------------

export type MigrationResult =
  | "ok"
  | "invalid-password"
  | "migration-error"
  | "error";

/**
 * Binds as the user to LDAP, which lets the server create the Kerberos
 * keys of a migrated account from its password.
 */
export const migratePassword = async (
  username: string,
  password: string
): Promise<{ result: MigrationResult; status: number }> => {
  const response = await postForm(MIGRATION_PATH, { username, password });
  if (!response) return { result: "error", status: 0 };
  const header = response.headers.get("X-IPA-Migrate-Result");
  const result: MigrationResult =
    header === "ok" ||
    header === "invalid-password" ||
    header === "migration-error"
      ? header
      : "error";
  return { result, status: response.status };
};

// ---------------------------------------------------------------------------
// Password (+OTP) login
// ---------------------------------------------------------------------------

/**
 * kinit error of an expired password when the KDC uses FAST (OTP users):
 * rpcserver.py `login_password.kinit` recognizes only "Cannot read
 * password" (the password-only case) as expired and answers
 * "invalid-password" here (FreeIPA 4.13.4, checked on the test server).
 */
const FAST_PASSWORD_EXPIRED =
  /kinit: Password has expired while getting initial credentials/;

interface PasswordLoginResult {
  ok: boolean;
  /** HTTP status, 0 when the server could not be reached. */
  status: number;
  reason?: LoginRejectionReason;
}

/**
 * Password (+OTP) login of the login page. Same request as `passwordLogin`
 * of the session layer (src/services/session/login.ts), but it also reads
 * the server message of the 401 page: an OTP user whose password expired
 * then gets "password-expired" (and the password change) instead of
 * "wrong password".
 */
export const passwordLoginWithReason = async (
  user: string,
  password: string
): Promise<PasswordLoginResult> => {
  const response = await postForm(PASSWORD_LOGIN_PATH, { user, password });
  if (!response) return { ok: false, status: 0 };
  const header = response.headers.get("X-IPA-Rejection-Reason") ?? undefined;
  if (response.status === 200 && !header) {
    return { ok: true, status: 200 };
  }
  let reason: LoginRejectionReason | undefined = header;
  if (reason === "invalid-password") {
    const message = parseUnauthorizedMessage(
      await response.text().catch(() => "")
    );
    if (message && FAST_PASSWORD_EXPIRED.test(message)) {
      reason = "password-expired";
    }
  }
  return { ok: false, status: response.status, reason };
};

// ---------------------------------------------------------------------------
// Session refused after a successful authentication
// ---------------------------------------------------------------------------

/**
 * Why the JSON-RPC endpoint refuses the session although the KDC accepted
 * the credentials (rpcserver.py jsonserver_session):
 * - `denied`: the principal has no IPA entry it can bind as (ACIError), for
 *   example a user of a trusted domain without ID override in the Default
 *   Trust View or a ticket of another realm
 * - `account-disabled`: the account was disabled after the ticket was issued
 */
export type SessionRejection = "denied" | "account-disabled";

interface SessionCheck {
  /** HTTP status of the check, 0 when the server cannot be reached. */
  status: number;
  rejection?: SessionRejection;
  /** Message of the server (English), from the 401 page. */
  message?: string;
}

const REJECTION_HEADER_VALUES: Record<string, SessionRejection> = {
  denied: "denied",
  "account disabled": "account-disabled",
};

/**
 * The 401 page of rpcserver.py (`_unauthorized_template`): the message is
 * the (escaped) text of the only <strong> element.
 */
export const parseUnauthorizedMessage = (html: unknown): string | undefined => {
  if (typeof html !== "string" || !html.includes("Invalid Authentication")) {
    return undefined;
  }
  const match = /<strong>([\s\S]*?)<\/strong>/i.exec(html);
  const message = match ? decodeHtmlEntities(match[1]).trim() : "";
  return message === "" ? undefined : message;
};

/**
 * An RTK Query error of a JSON-RPC request that the server refused with its
 * own 401 page (rejection reason) and not with the "please authenticate"
 * page of Apache (no session / Kerberos challenge).
 */
export const isSessionRefusedError = (error: unknown): boolean => {
  if (getHttpStatus(error) !== 401) return false;
  const body = (error as { data?: unknown }).data;
  return typeof body === "string" && body.includes("Invalid Authentication");
};

const loginPagesApi = api.injectEndpoints({
  endpoints: (build) => ({
    /**
     * `whoami` without re-authentication; reports the rejection reason when
     * the server refuses the session (HTTP 401).
     */
    loginPagesSessionCheck: build.mutation<SessionCheck, void>({
      async queryFn(_arg, _api, _extraOptions, baseQuery) {
        const result = await baseQuery(
          getCommand({ method: "whoami", params: [[], {}] })
        );
        const response = (result.meta as FetchBaseQueryMeta | undefined)
          ?.response;
        const status = response?.status ?? getHttpStatus(result.error) ?? 0;
        const header = response?.headers.get("X-IPA-Rejection-Reason") ?? "";
        const rejection = REJECTION_HEADER_VALUES[header.toLowerCase()];
        const body = (result.error as { data?: unknown } | undefined)?.data;
        return {
          data: {
            status,
            rejection: status === 401 ? rejection : undefined,
            message:
              status === 401 ? parseUnauthorizedMessage(body) : undefined,
          },
        };
      },
      extraOptions: { noReauth: true },
    }),
  }),
  overrideExisting: false,
});

export const { useLoginPagesSessionCheckMutation } = loginPagesApi;
