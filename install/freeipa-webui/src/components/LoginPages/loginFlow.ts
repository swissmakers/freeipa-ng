/**
 * Navigation between the login pages and the final step of every login.
 *
 * The pages pass each other only non-secret data through the router state
 * (user name, which notice to show, the page to return to). Passwords never
 * go into the history.
 */
import React from "react";
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { authApi } from "src/services/rpcAuth";
import { setKerberosAutoLoginDisabled } from "src/services/session/login";
import {
  isSessionRefusedError,
  SessionRejection,
  useLoginPagesSessionCheckMutation,
} from "src/services/rpcLoginPages";
import type { KeyOf } from "src/i18n";

/** Message the login page shows after another page sent the user back. */
export type LoginNotice =
  | "passwordChanged"
  | "passwordChangedOtp"
  | "otpSynced"
  | "migrated";

export const LOGIN_NOTICE_KEYS: Record<LoginNotice, KeyOf<"login-pages">> = {
  passwordChanged: "login.notices.passwordChanged",
  passwordChangedOtp: "login.notices.passwordChangedOtp",
  otpSynced: "login.notices.otpSynced",
  migrated: "login.notices.migrated",
};

/** Router state of /login, /sync-otp and /migration. */
export interface LoginPagesState {
  username?: string;
  notice?: LoginNotice;
  /**
   * Page of the application that was requested before the login (kept on
   * the login page; the logged-in `/login` route may return to it).
   */
  from?: string;
}

/** Router state of /reset-password: `expired` when sent by the login page. */
export interface ResetPasswordState {
  username?: string;
  expired?: boolean;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

/** Only paths inside the application ("/hosts/x"), never "//host". */
const isAppPath = (value: unknown): value is string =>
  typeof value === "string" && /^\/(?![/\\])/.test(value);

export const readLoginPagesState = (state: unknown): LoginPagesState => {
  if (!isRecord(state)) return {};
  return {
    username: typeof state.username === "string" ? state.username : undefined,
    notice:
      typeof state.notice === "string" && state.notice in LOGIN_NOTICE_KEYS
        ? (state.notice as LoginNotice)
        : undefined,
    from: isAppPath(state.from) ? state.from : undefined,
  };
};

export const readResetPasswordState = (state: unknown): ResetPasswordState => {
  if (!isRecord(state)) return {};
  return {
    username: typeof state.username === "string" ? state.username : undefined,
    expired: state.expired === true,
  };
};

/** The server refused the session of an authenticated identity. */
interface SessionRefusal {
  rejection: SessionRejection;
  /** Server message (English), shown as detail. */
  message?: string;
}

const SESSION_REFUSAL_KEYS: Record<SessionRejection, KeyOf<"login-pages">> = {
  denied: "login.errors.sessionDenied",
  "account-disabled": "login.errors.accountDisabled",
};

type LoginCompletion =
  | { ok: true }
  | {
      ok: false;
      /** Set when the server refused the session (else: data not loaded). */
      refusal?: SessionRefusal;
    };

/** Translated message plus an optional server text. */
export interface LoginPagesMessage {
  key: KeyOf<"login-pages">;
  /** Message of the server (English) shown below the translated text. */
  detail?: string;
}

export const refusalMessage = (refusal: SessionRefusal): LoginPagesMessage => ({
  key: SESSION_REFUSAL_KEYS[refusal.rejection],
  detail: refusal.message,
});

/** Why a login whose credentials were accepted did not complete. */
export const completionFailureMessage = (
  completion: LoginCompletion
): LoginPagesMessage =>
  !completion.ok && completion.refusal
    ? refusalMessage(completion.refusal)
    : { key: "login.errors.metadata" };

/**
 * Asks the server why it refused the session (rejection reason of HTTP 401).
 */
const useSessionRefusalCheck = () => {
  const [checkSession] = useLoginPagesSessionCheckMutation();
  return React.useCallback(async (): Promise<SessionRefusal | undefined> => {
    try {
      const check = await checkSession().unwrap();
      return check.rejection
        ? { rejection: check.rejection, message: check.message }
        : undefined;
    } catch {
      return undefined;
    }
  }, [checkSession]);
};

/**
 * After the server accepted the credentials: load the initial data
 * (`userMetadata`). Once it is in the store the route tree switches to the
 * application and `/login` leads to the landing page, so the page that
 * calls this is usually unmounted on success.
 *
 * Kerberos, certificate and password logins only prove the credentials to
 * the KDC; the JSON-RPC endpoint can still refuse the session (account
 * disabled, AD user without ID override): the result then says why.
 */
export const useCompleteLogin = () => {
  const dispatch = useAppDispatch();
  const checkRefusal = useSessionRefusalCheck();
  return React.useCallback(async (): Promise<LoginCompletion> => {
    try {
      const metadata = await dispatch(
        authApi.endpoints.userMetadata.initiate(undefined, {
          forceRefetch: true,
          subscribe: false,
        })
      ).unwrap();
      if (!metadata.loggedInUser) return { ok: false };
    } catch (error) {
      if (!isSessionRefusedError(error)) return { ok: false };
      return { ok: false, refusal: await checkRefusal() };
    }
    // The user logged in again: silent Kerberos re-authentication is
    // allowed again after an earlier explicit logout
    setKerberosAutoLoginDisabled(false);
    return { ok: true };
  }, [dispatch, checkRefusal]);
};

const selectStartupMetadata = authApi.endpoints.userMetadata.select();

/**
 * The initial request of the application (or the last login attempt) was
 * refused by the server although the browser had valid Kerberos
 * credentials: report why once, when the login page opens.
 */
export const useStartupSessionRefusal = (
  onRefused: (refusal: SessionRefusal) => void
) => {
  const startupError = useAppSelector(
    (state) => selectStartupMetadata(state).error
  );
  const checkRefusal = useSessionRefusalCheck();
  React.useEffect(() => {
    if (!isSessionRefusedError(startupError)) return;
    let active = true;
    void checkRefusal().then((refusal) => {
      if (active && refusal) onRefused(refusal);
    });
    return () => {
      active = false;
    };
    // Only when the page opens
  }, []);
};
