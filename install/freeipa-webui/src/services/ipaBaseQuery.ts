/**
 * The one baseQuery of the RTK Query `api` (services/rpc.ts).
 *
 * For IPA JSON-RPC requests (POST ipa/session/json) it
 *  1. sets the API `version` of the command (and of every sub-command of a
 *     batch) to the version of the server; callers never need to know it.
 *     Until the server has reported its version (the `VersionMissing`
 *     message of the first response, or env.api_version) no version is
 *     sent, so the server uses its own: a hard-coded or newer version is
 *     never sent,
 *  2. handles an expired session (HTTP 401): tries a silent Kerberos login,
 *     otherwise asks for credentials in the re-authentication modal while
 *     the request waits, then repeats the request (all concurrent requests
 *     share one attempt),
 *     When the server still refuses the session after a successful
 *     re-authentication (account disabled meanwhile), the initial data is
 *     reloaded (notifySessionRefused): that logs out and the login page
 *     shows why,
 *  3. reloads the application when the server version or the principal of
 *     the session changes (legacy rpc.js behaviour),
 *  4. shows a warning when a search result was truncated by the size limit
 *     and marks `meta.truncated`,
 *  5. optionally (`extraOptions.rejectRpcErrors`) returns JSON-RPC errors as
 *     RTK Query errors (see rpcErrors.ts for the shape).
 * Other requests (login endpoints, static files) pass through unchanged.
 */
import {
  BaseQueryApi,
  BaseQueryFn,
  FetchArgs,
  fetchBaseQuery,
  FetchBaseQueryError,
  FetchBaseQueryMeta,
} from "@reduxjs/toolkit/query/react";
import { i18n } from "src/i18n";
import { addAlert } from "src/store/Global/alerts-slice";
import { reauthRequested } from "src/store/Global/session-slice";
import { toIpaRpcQueryError, isIpaRpcErrorObject } from "./rpcErrors";
import {
  getDetectedApiVersion,
  isLoggingOut,
  notifySessionRefused,
  parseApiVersionFromMessages,
  setDetectedApiVersion,
  trackServerIdentity,
  waitForInteractiveReauth,
} from "./session/sessionState";
import { isKerberosAutoLoginDisabled, kerberosLogin } from "./session/login";

const JSON_RPC_PATH = "ipa/session/json";

/** @public */
export interface IpaBaseQueryExtraOptions {
  /** Return JSON-RPC errors (HTTP 200 + `error`) as RTK Query errors. */
  rejectRpcErrors?: boolean;
  /** Do not show the "results truncated" warning for this endpoint. */
  suppressTruncationWarning?: boolean;
  /** Do not try to re-authenticate on HTTP 401. */
  noReauth?: boolean;
}

/** @public */
export type IpaBaseQueryMeta = FetchBaseQueryMeta & {
  /** A find command (or a batch item) reported `truncated: true`. */
  truncated?: boolean;
};

type IpaBaseQuery = BaseQueryFn<
  string | FetchArgs,
  unknown,
  FetchBaseQueryError,
  IpaBaseQueryExtraOptions,
  IpaBaseQueryMeta
>;

type JsonRpcCommand = { method: string; params?: unknown[] };
type JsonRpcArgs = FetchArgs & { body: JsonRpcCommand };

export const TRUNCATED_ALERT_NAME = "search-result-truncated";

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const isJsonRpcArgs = (args: unknown): args is JsonRpcArgs => {
  if (!isRecord(args) || typeof args.url !== "string") return false;
  if (args.url.replace(/^\/+/, "") !== JSON_RPC_PATH) return false;
  const body = args.body;
  return isRecord(body) && typeof body.method === "string";
};

const setVersion = (command: JsonRpcCommand, version: string | undefined) => {
  const params = Array.isArray(command.params) ? [...command.params] : [];
  if (params.length === 0) params.push([]);
  const options = isRecord(params[1]) ? { ...params[1] } : {};
  if (version) {
    options.version = version;
  } else {
    delete options.version;
  }
  params[1] = options;
  command.params = params;
};

/** Copy of the request with the API version applied (never mutates args). */
export const applyApiVersion = (
  args: JsonRpcArgs,
  version: string | undefined
): JsonRpcArgs => {
  const body: JsonRpcCommand = { ...args.body };
  setVersion(body, version);
  if (body.method === "batch" && Array.isArray(body.params?.[0])) {
    const commands = (body.params[0] as unknown[]).map((cmd) => {
      if (!isRecord(cmd) || typeof cmd.method !== "string") return cmd;
      const copy = { ...(cmd as JsonRpcCommand) };
      setVersion(copy, version);
      return copy;
    });
    body.params = [commands, ...(body.params ?? []).slice(1)];
  }
  return { ...args, body };
};

const isUnauthorized = (result: {
  error?: unknown;
  meta?: { response?: Response };
}) => {
  if (result.meta?.response?.status === 401) return true;
  const error = result.error as
    | { status?: unknown; originalStatus?: unknown }
    | undefined;
  return error?.status === 401 || error?.originalStatus === 401;
};

/**
 * HTTP 401 with the error page of rpcserver.py (the server refused the
 * session of an authenticated principal), not Apache's "please authenticate".
 */
const isRefusedSession = (result: { error?: unknown }) => {
  if (!isUnauthorized(result)) return false;
  const data = (result.error as { data?: unknown } | undefined)?.data;
  return typeof data === "string" && data.includes("Invalid Authentication");
};

/** `{count}` of the first truncated result, or undefined. */
export const findTruncation = (
  data: unknown
): { count: number } | undefined => {
  if (!isRecord(data) || !isRecord(data.result)) return undefined;
  const result = data.result;
  const countOf = (r: Record<string, unknown>) =>
    typeof r.count === "number"
      ? r.count
      : Array.isArray(r.result)
        ? r.result.length
        : 0;
  if (result.truncated === true) return { count: countOf(result) };
  if (Array.isArray(result.results)) {
    for (const item of result.results) {
      if (isRecord(item) && item.truncated === true) {
        return { count: countOf(item) };
      }
    }
  }
  return undefined;
};

const getStoredApiVersion = (api: BaseQueryApi): string | undefined => {
  const state = api.getState() as {
    global?: { environment?: { api_version?: unknown } };
  };
  const version = state.global?.environment?.api_version;
  return typeof version === "string" && version !== "" ? version : undefined;
};

/**
 * Version to send: the one the server reported, else env.api_version from
 * the initial batch, else none (the server then assumes its own version).
 */
const currentApiVersion = (api: BaseQueryApi) =>
  getDetectedApiVersion() ?? getStoredApiVersion(api);

const isLoggedIn = (api: BaseQueryApi) => {
  const state = api.getState() as { global?: { loggedInUser?: unknown } };
  return (
    typeof state.global?.loggedInUser === "string" &&
    state.global.loggedInUser !== ""
  );
};

let reauthInFlight: Promise<boolean> | null = null;

/** One shared re-authentication attempt: Kerberos first, then the modal. */
const reauthenticate = (api: BaseQueryApi): Promise<boolean> => {
  if (isLoggingOut()) return Promise.resolve(false);
  if (!reauthInFlight) {
    reauthInFlight = (async () => {
      if (!isKerberosAutoLoginDisabled()) {
        const krb = await kerberosLogin();
        if (krb.ok) return true;
      }
      // Before the first successful login the login page handles
      // authentication; only an expired session opens the modal.
      if (!isLoggedIn(api)) return false;
      const waiting = waitForInteractiveReauth();
      api.dispatch(reauthRequested());
      return waiting;
    })().finally(() => {
      reauthInFlight = null;
    });
  }
  return reauthInFlight;
};

const warnTruncated = (api: BaseQueryApi, count: number) => {
  const state = api.getState() as { alerts?: { name: string }[] };
  if (state.alerts?.some((alert) => alert.name === TRUNCATED_ALERT_NAME)) {
    return;
  }
  api.dispatch(
    addAlert({
      name: TRUNCATED_ALERT_NAME,
      title: i18n.t("common:messages.truncated", { counter: count }),
      variant: "warning",
    })
  );
};

const createIpaBaseQuery = (
  baseUrl: string = typeof window !== "undefined" && window.location?.origin
    ? window.location.origin + "/"
    : "/"
): IpaBaseQuery => {
  const raw = fetchBaseQuery({
    baseUrl,
    prepareHeaders: (headers) => {
      if (!headers.has("Accept-Language")) {
        headers.set("Accept-Language", i18n.language);
      }
      return headers;
    },
  });

  return async (args, api, extraOptions) => {
    if (!isJsonRpcArgs(args)) {
      return raw(args, api, extraOptions ?? {});
    }
    const options = extraOptions ?? {};

    let result = await raw(
      applyApiVersion(args, currentApiVersion(api)),
      api,
      {}
    );
    if (isUnauthorized(result) && !options.noReauth) {
      if (await reauthenticate(api)) {
        result = await raw(
          applyApiVersion(args, currentApiVersion(api)),
          api,
          {}
        );
        if (isRefusedSession(result) && isLoggedIn(api) && !isLoggingOut()) {
          notifySessionRefused(api.dispatch);
        }
      }
    }

    if (result.data !== undefined && isRecord(result.data)) {
      trackServerIdentity(result.data);
      if (!getDetectedApiVersion()) {
        const version = parseApiVersionFromMessages(result.data);
        if (version) setDetectedApiVersion(version);
      }
      const truncation = findTruncation(result.data);
      const meta: IpaBaseQueryMeta | undefined = result.meta
        ? { ...result.meta, truncated: truncation !== undefined }
        : undefined;
      if (truncation && !options.suppressTruncationWarning) {
        warnTruncated(api, truncation.count);
      }
      if (options.rejectRpcErrors && isIpaRpcErrorObject(result.data.error)) {
        return { error: toIpaRpcQueryError(result.data.error), meta };
      }
      return { data: result.data, meta };
    }
    return result;
  };
};

export const ipaBaseQuery = createIpaBaseQuery();
