/**
 * Endpoints of the self-service pages (legacy self-service and AD
 * self-service menu profiles, Application_controller.js:181-275 and
 * navigation/menu_spec.js:344-386):
 *
 * - selfServiceUserList: users search of the self-service menu
 *   (`user_find --pkey-only` with sizelimit 0, then `user_show` of the
 *   visible page in one batch, like the legacy search facet)
 * - selfServiceUserMemberships: read-only "Is a member of" of a user
 *   (`user_show`, direct and indirect memberships)
 * - selfServiceSubidFind: subordinate IDs of a user (`subid_find --owner`)
 * - selfServicePasswd: change the own password (`passwd` with the current
 *   password and an optional OTP, legacy IPA.password_selfservice)
 * - selfServiceOtpTokenAdd: reduced OTP token adder of the self-service
 *   profile (type and description only, owner = logged-in user; legacy
 *   otptoken.adder_dialog with `selfservice_fields`)
 * - selfServiceSubidGenerate: auto-assign subordinate IDs to the own user
 * - selfServicePrincipalShow: profile of a host or service identity
 *   (`host_show` / `service_show --all --rights`)
 * - selfServicePrincipalMod: save the changed attributes of that profile
 *   (`host_mod` / `service_mod`, only attributes the entry may write)
 *
 * API commands (API.txt): user_find, user_show, subid_find, subid_generate,
 * passwd, otptoken_add, host_show, host_mod, service_show, service_mod.
 */
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import {
  MEMBERSHIP_RELATIONS,
  MembershipRelation,
  PrincipalProfileEntry,
  SelfServiceUserRow,
  apiToPrincipalProfile,
  apiToSelfServiceUserRow,
  apiToSubid,
  membershipsOf,
  SelfServiceSubid,
  UserMemberships,
} from "src/utils/selfServiceUtils";

interface SelfServiceUserListPayload {
  searchValue: string;
  /** First row of the page (0-based). */
  startIdx: number;
  /** Row after the last row of the page. */
  stopIdx: number;
}

interface SelfServiceUserList {
  /** Number of users matching the search (all pages). */
  totalCount: number;
  /** Users of the requested page. */
  users: SelfServiceUserRow[];
}

interface SelfServicePasswdPayload {
  uid: string;
  password: string;
  currentPassword: string;
  otp?: string;
}

interface SelfServiceOtpTokenAddPayload {
  type: "totp" | "hotp";
  description: string;
  /** uid of the logged-in user (legacy sets ipatokenowner = whoami uid). */
  owner: string;
}

interface AddedOtpToken {
  ipatokenuniqueid: string;
  /** otpauth:// URI for the QR code. */
  uri: string;
}

/** JSON-RPC envelope of a single command result. */
interface EntryResponse {
  result: {
    result: Record<string, unknown>;
    value?: unknown;
    summary?: string | null;
  };
}

interface FindResponse {
  result: {
    result: Record<string, unknown>[];
    count: number;
    truncated: boolean;
  };
}

interface BatchItem {
  result?: Record<string, unknown>;
  error?: unknown;
}

interface BatchResponse {
  result: { results: BatchItem[] };
}

const firstString = (value: unknown): string => {
  if (Array.isArray(value)) return value.length > 0 ? String(value[0]) : "";
  return value === undefined || value === null ? "" : String(value);
};

const selfServiceApi = api.injectEndpoints({
  endpoints: (build) => ({
    selfServiceUserList: build.query<
      SelfServiceUserList,
      SelfServiceUserListPayload
    >({
      async queryFn(payload, _queryApi, _extraOptions, fetchWithBQ) {
        const found = await fetchWithBQ({
          ...getCommand({
            method: "user_find",
            params: [[payload.searchValue], { pkey_only: true, sizelimit: 0 }],
          }),
        });
        if (found.error) return { error: found.error };
        const uids = ((found.data as FindResponse).result.result ?? [])
          .map((entry) => firstString(entry.uid))
          .filter((uid) => uid !== "")
          .sort((a, b) => a.localeCompare(b));
        const page = uids.slice(Math.max(0, payload.startIdx), payload.stopIdx);
        if (page.length === 0) {
          return { data: { totalCount: uids.length, users: [] } };
        }
        const commands: Command[] = page.map((uid) => ({
          method: "user_show",
          params: [[uid], { no_members: true }],
        }));
        const shown = await fetchWithBQ(getBatchCommand(commands));
        if (shown.error) return { error: shown.error };
        const results = (shown.data as BatchResponse).result.results ?? [];
        const users = results
          .filter((item) => item && item.result && !item.error)
          .map((item) =>
            apiToSelfServiceUserRow(item.result as Record<string, unknown>)
          );
        return { data: { totalCount: uids.length, users } };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("user")],
    }),
    selfServiceUserMemberships: build.query<UserMemberships, string>({
      query: (uid) => getCommand({ method: "user_show", params: [[uid], {}] }),
      transformResponse: (response: EntryResponse) =>
        membershipsOf(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [
        ipaObjectTag("user"),
        ...MEMBERSHIP_RELATIONS.map((relation: MembershipRelation) =>
          ipaObjectTag(relation)
        ),
      ],
    }),
    selfServiceSubidFind: build.query<SelfServiceSubid[], string>({
      query: (uid) =>
        getCommand({
          method: "subid_find",
          params: [[], { ipaowner: uid, sizelimit: 0 }],
        }),
      transformResponse: (response: FindResponse) =>
        (response.result.result ?? []).map(apiToSubid),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("subid")],
    }),
    selfServicePasswd: build.mutation<EntryResponse, SelfServicePasswdPayload>({
      query: ({ uid, password, currentPassword, otp }) => {
        const options: Record<string, string> = {
          password,
          current_password: currentPassword,
        };
        if (otp) options.otp = otp;
        return getCommand({ method: "passwd", params: [[uid], options] });
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: ["FullUser", ipaObjectTag("user")],
    }),
    selfServiceOtpTokenAdd: build.mutation<
      AddedOtpToken,
      SelfServiceOtpTokenAddPayload
    >({
      query: ({ type, description, owner }) => {
        const options: Record<string, string> = { type, ipatokenowner: owner };
        if (description.trim() !== "") options.description = description;
        // No ID: the server generates one (legacy self-service adder)
        return getCommand({ method: "otptoken_add", params: [[], options] });
      },
      transformResponse: (response: EntryResponse): AddedOtpToken => ({
        ipatokenuniqueid: firstString(response.result.result.ipatokenuniqueid),
        uri: firstString(response.result.result.uri),
      }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("otptoken"), "FullUser"],
    }),
    selfServiceSubidGenerate: build.mutation<EntryResponse, string>({
      query: (uid) =>
        getCommand({
          method: "subid_generate",
          params: [[], { ipaowner: uid }],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [
        ipaObjectTag("subid"),
        ipaObjectTag("user"),
        "FullUser",
      ],
    }),
    selfServicePrincipalShow: build.query<
      PrincipalProfileEntry,
      { object: "host" | "service"; pkey: string }
    >({
      query: ({ object, pkey }) =>
        getCommand({
          method: object + "_show",
          params: [[pkey], { all: true, rights: true }],
        }),
      transformResponse: (response: EntryResponse) =>
        apiToPrincipalProfile(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: (_result, _error, arg) => [ipaObjectTag(arg.object)],
    }),
    selfServicePrincipalMod: build.mutation<
      EntryResponse,
      {
        object: "host" | "service";
        pkey: string;
        /** Changed attributes; an empty string removes the value. */
        changes: Record<string, string>;
      }
    >({
      // IPA removes an attribute whose option is an empty string
      query: ({ object, pkey, changes }) =>
        getCommand({ method: object + "_mod", params: [[pkey], changes] }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: (_result, _error, arg) => [ipaObjectTag(arg.object)],
    }),
  }),
  overrideExisting: false,
});

export const {
  useSelfServiceUserListQuery,
  useSelfServiceUserMembershipsQuery,
  useSelfServiceSubidFindQuery,
  useSelfServicePasswdMutation,
  useSelfServiceOtpTokenAddMutation,
  useSelfServiceSubidGenerateMutation,
  useSelfServicePrincipalShowQuery,
  useSelfServicePrincipalModMutation,
} = selfServiceApi;
