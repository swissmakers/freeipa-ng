import {
  api,
  BatchRPCResponse,
  Command,
  FindRPCResponse,
  getBatchCommand,
  getCommand,
} from "./rpc";
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import {
  buildIdentity,
  LoggedInIdentity,
  parseWhoami,
  profileOf,
  UiProfile,
  WhoamiInfo,
  whoamiShowMethod,
} from "src/utils/identityUtils";
import { setSessionRefusedHandler } from "./session/sessionState";

/**
 * Endpoints: logout, userMetadata (initial data). The session login
 * endpoints are plain form posts: src/services/session/login.ts and
 * src/services/rpcLoginPages.ts.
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

// API
const extendedApi = api.injectEndpoints({
  endpoints: (build) => ({
    logout: build.mutation<FindRPCResponse, void>({
      query: () =>
        getCommand({
          method: "session_logout",
          params: [[], {}],
        }),
      extraOptions: { noReauth: true },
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
          if (entry && whoami.has_management_role === undefined) {
            const roles = [entry.memberof_role, entry.memberofindirect_role]
              .flatMap((value) => (Array.isArray(value) ? value : []))
              .filter((value): value is string => typeof value === "string");
            entry.has_management_role = false;
            for (const role of new Set(roles)) {
              const response = await fetchWithBQ(
                getCommand({
                  method: "role_show",
                  params: [[role], { all: true }],
                })
              );
              const details = (response.data as FindRPCResponse | undefined)
                ?.result?.result as Record<string, unknown> | undefined;
              if (
                Array.isArray(details?.memberof_privilege) &&
                details.memberof_privilege.length > 0
              ) {
                entry.has_management_role = true;
                break;
              }
            }
          }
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

// The server refuses the session although the re-authentication succeeded
// (e.g. the account was disabled meanwhile): reload the initial data. It
// fails with the refusal, which logs out (global-slice), and the login page
// shows the reason.
setSessionRefusedHandler((dispatch) => {
  dispatch(
    authApi.endpoints.userMetadata.initiate(undefined, {
      forceRefetch: true,
      subscribe: false,
    })
  );
});

export const { useLogoutMutation, useUserMetadataQuery } = authApi;
