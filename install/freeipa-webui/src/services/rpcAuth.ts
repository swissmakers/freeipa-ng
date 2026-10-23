import {
  api,
  BatchRPCResponse,
  Command,
  FindRPCResponse,
  getBatchCommand,
  getCommand,
} from "./rpc";
import {
  FetchBaseQueryError,
  FetchBaseQueryMeta,
} from "@reduxjs/toolkit/query";
import {
  buildIdentity,
  LoggedInIdentity,
  parseWhoami,
  profileOf,
  UiProfile,
  WhoamiInfo,
  whoamiShowMethod,
} from "src/utils/identityUtils";

/**
 * Endpoints: userPasswordLogin, logout
 *
 * API commands:
 * - session_logout: https://freeipa.readthedocs.io/en/latest/api/session_logout.html
 */

// Initial batch. Keep the order: results are read by index below.
const BATCH_COMMANDS_AUTH = [
  "config_show",
  "whoami",
  "env",
  "dns_is_enabled",
  "trustconfig_show",
  "domainlevel_get",
  "ca_is_enabled",
  "vaultconfig_show",
  "kra_is_enabled",
];

const BATCH_COMMANDS_AUTH_PAYLOAD: Command[] = BATCH_COMMANDS_AUTH.map(
  (method) => {
    return {
      method: method,
      params: [[], {}],
    };
  }
);

export interface UserMetadata {
  ipaServerConfiguration: Record<string, unknown>;
  /**
   * Primary key of the logged-in identity: uid for IPA users, the AD name
   * for AD users (idoverrideuser), the FQDN for hosts and the principal for
   * services. "" when nobody is logged in.
   */
  loggedInUser: string;
  environment: Record<string, unknown>;
  dnsIsEnabled: boolean;
  trustConfiguration: Record<string, unknown>;
  domainLevel: number;
  caIsEnabled: boolean;
  vaultConfiguration: Record<string, unknown>;
  /** Raw `whoami` result. */
  whoami: WhoamiInfo | null;
  /** Who is logged in and whether it is an administrator. */
  identity: LoggedInIdentity | null;
  /** Menu profile: admin, self-service or AD self-service. */
  profile: UiProfile;
  /** Trust support configured (trustconfig_show succeeded). */
  trustIsEnabled: boolean;
  /** KRA installed (vaults available). */
  kraIsEnabled: boolean;
}

type BatchItem = Record<string, unknown> & {
  result?: unknown;
  error?: unknown;
};

const succeeded = (item: BatchItem | undefined) =>
  item !== undefined && (item.error === null || item.error === undefined);

interface UserPasswordPayload {
  username: string;
  password: string;
}

export interface ResetPasswordPayload {
  username: string;
  oldPassword: string;
  newPassword: string;
  otp?: string;
}

export interface MetaResponse {
  request: Request;
  response: Response;
}

export interface ResponseOnPwdReset {
  response: FetchBaseQueryError;
  metaResponse: MetaResponse;
}

export interface SyncOtpPayload {
  user: string;
  password: string;
  first_code: string;
  second_code: string;
  token?: string;
}

// List of URLs
const LOGIN_URL = "/ipa/session/login_password";
const KERBEROS_URL = "/ipa/session/login_kerberos";
const X509_URL = "/ipa/session/login_x509";
const RESET_PASSWORD_URL = "/ipa/session/change_password";
const SYNC_OTP_URL = "/ipa/session/sync_token";

// Utils
const encodeURIObject = (obj: Record<string, string>) => {
  return Object.keys(obj)
    .map((key) => {
      return encodeURIComponent(key) + "=" + encodeURIComponent(obj[key]);
    })
    .join("&");
};

// API
const extendedApi = api.injectEndpoints({
  endpoints: (build) => ({
    userPasswordLogin: build.mutation<
      FindRPCResponse | MetaResponse,
      UserPasswordPayload
    >({
      query: (payload) => {
        const encodedCredentials = encodeURIObject({
          user: payload.username,
          password: payload.password,
        });

        const loginRequest = {
          url: LOGIN_URL,
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
          },
          body: encodedCredentials,
        };

        return loginRequest;
      },
      transformErrorResponse: (
        response: FetchBaseQueryError,
        meta: FetchBaseQueryMeta
      ) => {
        return meta as unknown as MetaResponse;
      },
    }),
    logout: build.mutation<FindRPCResponse, void>({
      query: () =>
        getCommand({
          method: "session_logout",
          params: [[], {}],
        }),
      extraOptions: { noReauth: true },
    }),
    krbLogin: build.mutation<FindRPCResponse | MetaResponse, void>({
      query: () => {
        const loginRequest = {
          url: KERBEROS_URL,
          method: "GET",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
          },
          responseHandler: (response) => response.json(),
        };
        return loginRequest;
      },
      transformErrorResponse: (
        response: FetchBaseQueryError,
        meta: FetchBaseQueryMeta
      ) => {
        return meta as unknown as MetaResponse;
      },
    }),
    x509Login: build.mutation<FindRPCResponse | MetaResponse, string>({
      query: (username) => {
        const encodedCredentials = encodeURIObject({
          username: username,
        });
        const loginRequest = {
          url: X509_URL + "?" + encodedCredentials,
          method: "GET",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
          },
          responseHandler: (response) => response.json(),
        };
        return loginRequest;
      },
      transformErrorResponse: (
        response: FetchBaseQueryError,
        meta: FetchBaseQueryMeta
      ) => {
        return meta as unknown as MetaResponse;
      },
    }),
    resetPassword: build.mutation<ResponseOnPwdReset, ResetPasswordPayload>({
      query: (payload) => {
        const encodedCredentials = encodeURIObject({
          user: payload.username,
          old_password: payload.oldPassword,
          new_password: payload.newPassword,
          ...(payload.otp && { otp: payload.otp }),
        });

        const resetPasswordRequest = {
          url: RESET_PASSWORD_URL,
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
          },
          body: encodedCredentials,
        };

        return resetPasswordRequest;
      },
      transformErrorResponse: (
        response: FetchBaseQueryError,
        meta: FetchBaseQueryMeta
      ) => {
        const responseData: ResponseOnPwdReset = {
          response: response as FetchBaseQueryError,
          metaResponse: meta as unknown as MetaResponse,
        };
        return responseData;
      },
    }),
    syncOtp: build.mutation<FindRPCResponse | MetaResponse, SyncOtpPayload>({
      query: (payload) => {
        const encodedCredentials = encodeURIObject({
          user: payload.user,
          password: payload.password,
          first_code: payload.first_code,
          second_code: payload.second_code,
          // The token ID is optional: without it the server tries all
          // tokens of the user.
          ...(payload.token ? { token: payload.token } : {}),
        });

        const syncOtpRequest = {
          url: SYNC_OTP_URL,
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
          },
          body: encodedCredentials,
        };

        return syncOtpRequest;
      },
      transformErrorResponse: (
        response: FetchBaseQueryError,
        meta: FetchBaseQueryMeta
      ) => {
        return meta as unknown as MetaResponse;
      },
    }),
    /**
     * Initial data: server configuration, environment, feature flags and the
     * logged-in identity. `whoami` tells which object the identity is; its
     * entry (`<object>_show --all`) decides admin vs. self-service.
     */
    userMetadata: build.query<UserMetadata, void>({
      async queryFn(_arg, _queryApi, _extraOptions, fetchWithBQ) {
        const batch = await fetchWithBQ(
          getBatchCommand(BATCH_COMMANDS_AUTH_PAYLOAD)
        );
        if (batch.error) {
          return { error: batch.error as FetchBaseQueryError };
        }
        const response = batch.data as BatchRPCResponse;
        const results = (response?.result?.results ?? []) as unknown as (
          | BatchItem
          | undefined
        )[];
        if (!response?.result || results.length === 0) {
          return {
            error: {
              status: "CUSTOM_ERROR",
              error: "Invalid response to the initial batch",
              data: response,
            } as FetchBaseQueryError,
          };
        }

        const whoami = parseWhoami(results[1]);
        let identity: LoggedInIdentity | null = null;
        if (whoami) {
          const show = await fetchWithBQ(
            getCommand({
              method: whoamiShowMethod(whoami),
              params: [whoami.arguments, { all: true }],
            })
          );
          const entry = (show.data as FindRPCResponse | undefined)?.result
            ?.result as Record<string, unknown> | undefined;
          identity = buildIdentity(whoami, entry);
        }

        const resultOf = <T>(idx: number, fallback: T): T =>
          succeeded(results[idx]) && results[idx]?.result !== undefined
            ? (results[idx]?.result as T)
            : fallback;

        return {
          data: {
            ipaServerConfiguration: resultOf(0, {}),
            loggedInUser: identity?.pkey ?? "",
            environment: resultOf(2, {}),
            dnsIsEnabled: resultOf<boolean>(3, false),
            trustConfiguration: resultOf(4, {}),
            domainLevel: resultOf<number>(5, 0),
            caIsEnabled: resultOf<boolean>(6, false),
            vaultConfiguration: resultOf(7, {}),
            whoami,
            identity,
            profile: profileOf(identity),
            trustIsEnabled: succeeded(results[4]),
            kraIsEnabled:
              resultOf<boolean>(8, false) === true || succeeded(results[7]),
          },
        };
      },
    }),
  }),
});

export const authApi = extendedApi;

export const {
  useUserPasswordLoginMutation,
  useLogoutMutation,
  useKrbLoginMutation,
  useX509LoginMutation,
  useResetPasswordMutation,
  useSyncOtpMutation,
  useUserMetadataQuery,
} = authApi;
