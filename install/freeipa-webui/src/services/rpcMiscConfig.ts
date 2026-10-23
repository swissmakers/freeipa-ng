/**
 * Endpoints of the "misc-config" area (legacy realmdomains.js,
 * passkeyconfig.js, user/stage user passkey widget, dnsforwardzone
 * permission actions, automember default group removal).
 *
 * API commands (API.txt):
 * - realmdomains_show, realmdomains_mod (associateddomain*, force)
 * - passkeyconfig_show, passkeyconfig_mod (iparequireuserverification?)
 * - user_add_passkey, user_remove_passkey,
 *   stageuser_add_passkey, stageuser_remove_passkey (uid, ipapasskey+)
 * - dnsforwardzone_show (managedby, idnszoneactive),
 *   dnsforwardzone_add_permission, dnsforwardzone_remove_permission,
 *   dnsforwardzone_enable, dnsforwardzone_disable, dnsforwardzone_del
 *   (idnsname)
 * - automember_default_group_remove (type)
 */
import { api, getCommand, ipaObjectTag } from "./rpc";
import {
  AttributeRights,
  isTrue,
  messagesOf,
  RpcMessage,
  stringList,
} from "src/utils/miscConfigUtils";

/** JSON-RPC envelope as returned by the baseQuery. */
interface RpcEnvelope<T> {
  result: T;
}

interface EntryResult {
  result: Record<string, unknown>;
  value?: unknown;
  summary?: string | null;
  messages?: unknown[];
}

interface SummaryResult {
  result: unknown;
  value?: unknown;
  summary?: string | null;
}

const REJECT = { rejectRpcErrors: true } as const;

const REALM_DOMAINS = ipaObjectTag("realmdomains");
const PASSKEY_CONFIG = ipaObjectTag("passkeyconfig");
const DNS_FORWARD_ZONE = ipaObjectTag("dnsforwardzone");
const PERMISSION = ipaObjectTag("permission");
const AUTOMEMBER = ipaObjectTag("automember");

interface RealmDomains {
  domains: string[];
  rights?: AttributeRights;
}

interface RealmDomainsModArgs {
  domains: string[];
  /** Skip the DNS check (legacy "Force update"). */
  force?: boolean;
}

interface RealmDomainsModResult extends RealmDomains {
  messages: RpcMessage[];
}

interface PasskeyConfig {
  requireUserVerification: boolean;
  rights?: AttributeRights;
}

interface PasskeyArgs {
  uid: string;
  passkeys: string[];
  /** Stage user (`stageuser_*_passkey`) instead of an active user. */
  stage?: boolean;
}

interface DnsForwardZonePermission {
  /** The zone has a "Manage DNS zone <name>" system permission. */
  hasPermission: boolean;
  /** `managedby` is writable (legacy `managedby_w` condition). */
  canManage: boolean;
  /** `idnszoneactive`: the zone is enabled. */
  isActive: boolean;
}

interface DnsForwardZoneActiveArgs {
  idnsname: string;
  active: boolean;
}

export type AutomemberType = "group" | "hostgroup";

const rightsOf = (entry: Record<string, unknown>) =>
  entry.attributelevelrights as AttributeRights | undefined;

const miscConfigApi = api.injectEndpoints({
  endpoints: (build) => ({
    realmDomainsShow: build.query<RealmDomains, void>({
      query: () =>
        getCommand({
          method: "realmdomains_show",
          params: [[], { all: true, rights: true }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) => ({
        domains: stringList(response.result.result.associateddomain),
        rights: rightsOf(response.result.result),
      }),
      providesTags: [REALM_DOMAINS],
    }),
    realmDomainsMod: build.mutation<RealmDomainsModResult, RealmDomainsModArgs>(
      {
        query: ({ domains, force }) =>
          getCommand({
            method: "realmdomains_mod",
            params: [
              [],
              {
                associateddomain: domains,
                ...(force ? { force: true } : {}),
              },
            ],
          }),
        extraOptions: REJECT,
        transformResponse: (response: RpcEnvelope<EntryResult>) => ({
          domains: stringList(response.result.result.associateddomain),
          messages: messagesOf(response.result),
        }),
        invalidatesTags: [REALM_DOMAINS],
      }
    ),
    passkeyConfigShow: build.query<PasskeyConfig, void>({
      query: () =>
        getCommand({
          method: "passkeyconfig_show",
          params: [[], { all: true, rights: true }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) => ({
        requireUserVerification: isTrue(
          response.result.result.iparequireuserverification
        ),
        rights: rightsOf(response.result.result),
      }),
      providesTags: [PASSKEY_CONFIG],
    }),
    passkeyConfigMod: build.mutation<PasskeyConfig, boolean>({
      query: (requireUserVerification) =>
        getCommand({
          method: "passkeyconfig_mod",
          params: [[], { iparequireuserverification: requireUserVerification }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) => ({
        requireUserVerification: isTrue(
          response.result.result.iparequireuserverification
        ),
      }),
      invalidatesTags: [PASSKEY_CONFIG],
    }),
    passkeyAdd: build.mutation<string[], PasskeyArgs>({
      query: ({ uid, passkeys, stage }) =>
        getCommand({
          method: stage ? "stageuser_add_passkey" : "user_add_passkey",
          params: [[uid, passkeys], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        stringList(response.result.result.ipapasskey),
      invalidatesTags: (_result, _error, { stage }) => [
        "FullUser",
        ipaObjectTag(stage ? "stageuser" : "user"),
      ],
    }),
    passkeyRemove: build.mutation<string[], PasskeyArgs>({
      query: ({ uid, passkeys, stage }) =>
        getCommand({
          method: stage ? "stageuser_remove_passkey" : "user_remove_passkey",
          params: [[uid, passkeys], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        stringList(response.result.result.ipapasskey),
      invalidatesTags: (_result, _error, { stage }) => [
        "FullUser",
        ipaObjectTag(stage ? "stageuser" : "user"),
      ],
    }),
    dnsForwardZonePermission: build.query<DnsForwardZonePermission, string>({
      query: (idnsname) =>
        getCommand({
          method: "dnsforwardzone_show",
          params: [[idnsname], { all: true, rights: true }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) => {
        const entry = response.result.result;
        const rights = rightsOf(entry);
        const managedBy = rights?.managedby;
        return {
          hasPermission: stringList(entry.managedby).length > 0,
          canManage: managedBy === undefined ? true : managedBy.includes("w"),
          // a boolean (or "TRUE" with older API versions)
          isActive: isTrue(entry.idnszoneactive),
        };
      },
      providesTags: [DNS_FORWARD_ZONE],
    }),
    /** dnsforwardzone_enable / dnsforwardzone_disable (legacy header actions). */
    dnsForwardZoneSetActive: build.mutation<string, DnsForwardZoneActiveArgs>({
      query: ({ idnsname, active }) =>
        getCommand({
          method: active ? "dnsforwardzone_enable" : "dnsforwardzone_disable",
          params: [[idnsname], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<SummaryResult>) =>
        response.result.summary ?? "",
      invalidatesTags: [DNS_FORWARD_ZONE],
    }),
    /** dnsforwardzone_del of one zone (legacy details "Delete"). */
    dnsForwardZoneDeleteOne: build.mutation<string, string>({
      query: (idnsname) =>
        getCommand({
          method: "dnsforwardzone_del",
          params: [[idnsname], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<SummaryResult>) =>
        response.result.summary ?? "",
      invalidatesTags: [DNS_FORWARD_ZONE, PERMISSION],
    }),
    dnsForwardZoneAddPermission: build.mutation<string, string>({
      query: (idnsname) =>
        getCommand({
          method: "dnsforwardzone_add_permission",
          params: [[idnsname], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<SummaryResult>) =>
        response.result.summary ?? "",
      invalidatesTags: [DNS_FORWARD_ZONE, PERMISSION],
    }),
    dnsForwardZoneRemovePermission: build.mutation<string, string>({
      query: (idnsname) =>
        getCommand({
          method: "dnsforwardzone_remove_permission",
          params: [[idnsname], {}],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<SummaryResult>) =>
        response.result.summary ?? "",
      invalidatesTags: [DNS_FORWARD_ZONE, PERMISSION],
    }),
    automemberDefaultGroupRemove: build.mutation<string, AutomemberType>({
      query: (type) =>
        getCommand({
          method: "automember_default_group_remove",
          params: [[], { type }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<SummaryResult>) =>
        response.result.summary ?? "",
      invalidatesTags: [AUTOMEMBER],
    }),
  }),
  overrideExisting: false,
});

export const {
  useRealmDomainsShowQuery,
  useRealmDomainsModMutation,
  usePasskeyConfigShowQuery,
  usePasskeyConfigModMutation,
  usePasskeyAddMutation,
  usePasskeyRemoveMutation,
  useDnsForwardZonePermissionQuery,
  useDnsForwardZoneSetActiveMutation,
  useDnsForwardZoneDeleteOneMutation,
  useDnsForwardZoneAddPermissionMutation,
  useDnsForwardZoneRemovePermissionMutation,
  useAutomemberDefaultGroupRemoveMutation,
} = miscConfigApi;
