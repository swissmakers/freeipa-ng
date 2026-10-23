/**
 * Uniform error handling for the IPA JSON-RPC API.
 *
 * The IPA server reports command errors with HTTP 200 and an `error` member
 * in the JSON body (`{"result": null, "error": {code, name, message, data}}`).
 * Transport problems (network, HTTP 4xx/5xx, unparsable body) surface as RTK
 * Query `FetchBaseQueryError`s. The helpers below turn any of these shapes
 * into one `IpaRpcError` / one human readable message, so pages do not need
 * to know where an error came from.
 *
 * Endpoints may opt into receiving JSON-RPC errors as RTK Query errors with
 * `extraOptions: { rejectRpcErrors: true }` (see ipaBaseQuery.ts). Such
 * errors are `{ status: "CUSTOM_ERROR", error: "<name>: <message>",
 * data: IpaRpcError }` and are recognised by `isIpaRpcQueryError`.
 */
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import { i18n } from "src/i18n";

/** @public */
export interface IpaRpcError {
  code: number;
  name: string;
  message: string;
  data?: Record<string, unknown>;
}

/** @public */
export interface IpaRpcQueryError {
  status: "CUSTOM_ERROR";
  error: string;
  data: IpaRpcError & { kind: "ipa-rpc" };
}

/**
 * Well-known IPA error codes (ipalib/errors.py).
 * @public
 */
export const IPA_ERROR_CODES = {
  VERSION_ERROR: 901,
  ACI_ERROR: 2100,
  NOT_FOUND: 4001,
  DUPLICATE_ENTRY: 4002,
  EMPTY_MODLIST: 4202,
  SEARCH_RESULT_TRUNCATED: 13017,
} as const;

export const isIpaRpcErrorObject = (value: unknown): value is IpaRpcError =>
  typeof value === "object" &&
  value !== null &&
  typeof (value as IpaRpcError).code === "number" &&
  typeof (value as IpaRpcError).message === "string";

export const toIpaRpcQueryError = (error: IpaRpcError): IpaRpcQueryError => ({
  status: "CUSTOM_ERROR",
  error: `${error.name ?? "IPA error"}: ${error.message}`,
  data: { ...error, kind: "ipa-rpc" },
});

export const isIpaRpcQueryError = (error: unknown): error is IpaRpcQueryError =>
  typeof error === "object" &&
  error !== null &&
  (error as IpaRpcQueryError).status === "CUSTOM_ERROR" &&
  isIpaRpcErrorObject((error as IpaRpcQueryError).data) &&
  (error as IpaRpcQueryError).data.kind === "ipa-rpc";

/**
 * Extract the IPA error from an RTK Query error, a JSON-RPC response
 * (`{error: {...}}`) or a batch item. Returns undefined if there is none.
 */
export const getRpcError = (value: unknown): IpaRpcError | undefined => {
  if (value === null || typeof value !== "object") return undefined;
  if (isIpaRpcQueryError(value)) {
    const rest: Partial<IpaRpcQueryError["data"]> = { ...value.data };
    delete rest.kind;
    return rest as IpaRpcError;
  }
  const embedded = (value as { error?: unknown }).error;
  if (isIpaRpcErrorObject(embedded)) return embedded;
  // batch items carry the error message as string plus error_code/error_name
  const item = value as {
    error?: unknown;
    error_code?: unknown;
    error_name?: unknown;
    error_kw?: unknown;
  };
  if (typeof item.error === "string" && typeof item.error_code === "number") {
    return {
      code: item.error_code,
      name: typeof item.error_name === "string" ? item.error_name : "",
      message: item.error,
      data:
        typeof item.error_kw === "object" && item.error_kw !== null
          ? (item.error_kw as Record<string, unknown>)
          : undefined,
    };
  }
  return undefined;
};

/** Errors of all failed sub-commands of a `batch` response. */
export const getBatchRpcErrors = (response: unknown): IpaRpcError[] => {
  const top = getRpcError(response);
  if (top) return [top];
  const results = (response as { result?: { results?: unknown[] } })?.result
    ?.results;
  if (!Array.isArray(results)) return [];
  return results
    .map((item) => getRpcError(item))
    .filter((e): e is IpaRpcError => e !== undefined);
};

type AnyError =
  | FetchBaseQueryError
  | SerializedError
  | IpaRpcError
  | null
  | undefined;

/** Human readable, translated message for any error shape. */
export const describeError = (error: AnyError): string => {
  if (!error) return i18n.t("common:messages.unknownError");
  const rpcError = isIpaRpcErrorObject(error) ? error : getRpcError(error);
  if (rpcError) return rpcError.message;
  if ("status" in error) {
    const status = error.status;
    if (typeof status === "number") {
      return i18n.t("common:messages.httpError", { status });
    }
    switch (status) {
      case "FETCH_ERROR":
        return i18n.t("common:messages.networkError");
      case "PARSING_ERROR":
        return i18n.t("common:messages.httpError", {
          status: error.originalStatus,
        });
      case "TIMEOUT_ERROR":
      case "CUSTOM_ERROR":
        return error.error;
    }
  }
  if ("message" in error && typeof error.message === "string") {
    return error.message;
  }
  return i18n.t("common:messages.unknownError");
};

/** HTTP status of a transport error (401, 500, ...), if any. */
export const getHttpStatus = (error: unknown): number | undefined => {
  if (error === null || typeof error !== "object") return undefined;
  const e = error as { status?: unknown; originalStatus?: unknown };
  if (typeof e.status === "number") return e.status;
  if (typeof e.originalStatus === "number") return e.originalStatus;
  return undefined;
};
