/**
 * Process-wide session bookkeeping used by the central baseQuery
 * (ipaBaseQuery.ts). It lives outside Redux on purpose: it holds promises
 * and callbacks that must be shared by concurrent requests.
 *
 * - API version reported by the server, so commands never carry a
 *   hard-coded version
 * - server version and principal of the first response; a later change
 *   (server upgraded, user switched) reloads the application like the
 *   legacy UI (install/ui/src/freeipa/rpc.js:396-402)
 * - one shared re-authentication attempt for all requests that hit 401
 * - logout flag that suppresses re-authentication while logging out
 */

type ReloadReason = "server-version" | "principal";

interface SessionState {
  apiVersion?: string;
  serverVersion?: string;
  principal?: string;
  loggingOut: boolean;
  reloading: boolean;
}

const initialState = (): SessionState => ({
  loggingOut: false,
  reloading: false,
});

let state: SessionState = initialState();

let reloadHandler: (reason: ReloadReason) => void = () => {
  window.location.reload();
};

// ---------------------------------------------------------------------------
// API version
// ---------------------------------------------------------------------------

export const getDetectedApiVersion = () => state.apiVersion;

export const setDetectedApiVersion = (version: string | undefined) => {
  state.apiVersion = version;
};

/**
 * API version of the server from a JSON-RPC response to a command sent
 * without version: `result.messages` then contains
 * `{name: "VersionMissing", data: {server_version: "2.257"}}`.
 */
export const parseApiVersionFromMessages = (response: unknown) => {
  const messages = (response as { result?: { messages?: unknown } })?.result
    ?.messages;
  if (!Array.isArray(messages)) return undefined;
  for (const message of messages) {
    const m = message as {
      name?: unknown;
      data?: { server_version?: unknown };
    };
    const version = m?.data?.server_version;
    if (
      m?.name === "VersionMissing" &&
      typeof version === "string" &&
      /^\d+\.\d+$/.test(version)
    ) {
      return version;
    }
  }
  return undefined;
};

// ---------------------------------------------------------------------------
// Server identity tracking
// ---------------------------------------------------------------------------

const triggerReload = (reason: ReloadReason) => {
  if (state.reloading) return;
  state.reloading = true;
  reloadHandler(reason);
};

/**
 * Record the `version` and `principal` of a JSON-RPC response. Returns true
 * when a change was detected and the application is being reloaded.
 */
export const trackServerIdentity = (response: unknown): boolean => {
  if (response === null || typeof response !== "object") return false;
  const { version, principal } = response as {
    version?: unknown;
    principal?: unknown;
  };
  if (typeof version === "string" && version !== "") {
    if (state.serverVersion === undefined) {
      state.serverVersion = version;
    } else if (state.serverVersion !== version) {
      triggerReload("server-version");
      return true;
    }
  }
  if (typeof principal === "string" && principal !== "") {
    const normalized = principal.toLowerCase();
    if (state.principal === undefined) {
      state.principal = normalized;
    } else if (state.principal !== normalized) {
      triggerReload("principal");
      return true;
    }
  }
  return false;
};

// ---------------------------------------------------------------------------
// Logout
// ---------------------------------------------------------------------------

export const beginLogout = () => {
  state.loggingOut = true;
};

export const endLogout = () => {
  state.loggingOut = false;
};

export const isLoggingOut = () => state.loggingOut;

// ---------------------------------------------------------------------------
// Interactive re-authentication (login modal)
// ---------------------------------------------------------------------------

let pendingReauth: {
  promise: Promise<boolean>;
  resolve: (ok: boolean) => void;
} | null = null;

/**
 * Promise that resolves when the user finished the re-authentication modal
 * (true = logged in again, false = cancelled). Concurrent callers share it.
 */
export const waitForInteractiveReauth = (): Promise<boolean> => {
  if (!pendingReauth) {
    let resolve: (ok: boolean) => void = () => {};
    const promise = new Promise<boolean>((r) => {
      resolve = r;
    });
    pendingReauth = { promise, resolve };
  }
  return pendingReauth.promise;
};

export const isInteractiveReauthPending = () => pendingReauth !== null;

/** Called by the re-authentication modal. */
export const completeInteractiveReauth = (ok: boolean) => {
  const pending = pendingReauth;
  pendingReauth = null;
  pending?.resolve(ok);
};

// ---------------------------------------------------------------------------
// Session refused by the server
// ---------------------------------------------------------------------------

type SessionRefusedHandler = (dispatch: (action: unknown) => unknown) => void;

let sessionRefusedHandler: SessionRefusedHandler = () => {};

/**
 * What to do when the server refuses the session of a logged-in user although
 * the re-authentication succeeded (HTTP 401 "Invalid Authentication", e.g.
 * the account was disabled meanwhile). Registered by services/rpcAuth.ts,
 * which reloads the initial data (the baseQuery cannot import it).
 */
export const setSessionRefusedHandler = (handler: SessionRefusedHandler) => {
  sessionRefusedHandler = handler;
};

export const notifySessionRefused = (
  dispatch: (action: unknown) => unknown
) => {
  sessionRefusedHandler(dispatch);
};

// ---------------------------------------------------------------------------
// Test support
// ---------------------------------------------------------------------------

/** Replace window.location.reload (tests, or embedding). */
export const setReloadHandler = (handler: (reason: ReloadReason) => void) => {
  reloadHandler = handler;
};

/** Only for unit tests. */
export const resetSessionStateForTests = () => {
  state = initialState();
  pendingReauth?.resolve(false);
  pendingReauth = null;
};
