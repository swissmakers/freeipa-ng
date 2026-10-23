/**
 * Plain fetch helpers for the IPA session login endpoints. They do not go
 * through RTK Query because the endpoints answer with empty/HTML bodies and
 * signal the outcome with the HTTP status and the X-IPA-Rejection-Reason
 * header (ipaserver/rpcserver.py).
 */

/** Values of the X-IPA-Rejection-Reason header. */
export type LoginRejectionReason =
  | "password-expired"
  | "krbprincipal-expired"
  | "invalid-password"
  | "user-locked"
  | "denied"
  | string;

interface LoginResult {
  ok: boolean;
  status: number;
  reason?: LoginRejectionReason;
}

const absolute = (path: string) =>
  typeof window !== "undefined" && window.location?.origin
    ? window.location.origin + path
    : path;

const KERBEROS_LOGIN_PATH = "/ipa/session/login_kerberos";
const PASSWORD_LOGIN_PATH = "/ipa/session/login_password";

const KERBEROS_DISABLED_KEY = "isKerberosDisabled";

/** Set after an explicit logout so the UI does not log in again silently. */
export const isKerberosAutoLoginDisabled = () => {
  try {
    return window.sessionStorage.getItem(KERBEROS_DISABLED_KEY) === "true";
  } catch {
    return false;
  }
};

export const setKerberosAutoLoginDisabled = (disabled: boolean) => {
  try {
    if (disabled) {
      window.sessionStorage.setItem(KERBEROS_DISABLED_KEY, "true");
    } else {
      window.sessionStorage.removeItem(KERBEROS_DISABLED_KEY);
    }
  } catch {
    // storage not available
  }
};

/** GSSAPI login with the browser's Kerberos ticket (no UI interaction). */
export const kerberosLogin = async (): Promise<LoginResult> => {
  try {
    const response = await fetch(absolute(KERBEROS_LOGIN_PATH), {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
    return { ok: response.status === 200, status: response.status };
  } catch {
    return { ok: false, status: 0 };
  }
};

/** Form based password (+OTP) login. */
export const passwordLogin = async (
  user: string,
  password: string
): Promise<LoginResult> => {
  const body = new URLSearchParams({ user, password }).toString();
  try {
    const response = await fetch(absolute(PASSWORD_LOGIN_PATH), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
      },
      body,
    });
    const reason = response.headers.get("X-IPA-Rejection-Reason") ?? undefined;
    return {
      ok: response.status === 200 && !reason,
      status: response.status,
      reason,
    };
  } catch {
    return { ok: false, status: 0 };
  }
};
