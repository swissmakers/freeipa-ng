/**
 * Endpoints of the service delegation pages (resource-based constrained
 * delegation, S4U2Proxy). Neither the legacy UI nor upstream had them
 * (freeipa-webui issue #1150).
 *
 * API commands (API.txt):
 * - servicedelegationrule_find, _show, _add, _del (cn)
 * - servicedelegationrule_add_member / _remove_member (principal*)
 * - servicedelegationrule_add_target / _remove_target (servicedelegationtarget*)
 * - servicedelegationtarget_find, _show, _add, _del (cn)
 * - servicedelegationtarget_add_member / _remove_member (principal*)
 * - service_find, host_find (pkey_only: principal suggestions)
 */
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import { getRpcError, IpaRpcError } from "./rpcErrors";
import {
  apiToServiceDelegation,
  AttributeRights,
  failedMembersOf,
  FailedMember,
  firstValue,
  ServiceDelegation,
  ServiceDelegationKind,
} from "src/utils/miscConfigUtils";

interface RpcEnvelope<T> {
  result: T;
}

interface FindResult {
  result: Record<string, unknown>[];
  count: number;
  truncated: boolean;
}

interface EntryResult {
  result: Record<string, unknown>;
  value?: unknown;
  summary?: string | null;
}

interface BatchResult {
  results: Record<string, unknown>[];
}

const REJECT = { rejectRpcErrors: true } as const;

const objectOf = (kind: ServiceDelegationKind) =>
  kind === "rule" ? "servicedelegationrule" : "servicedelegationtarget";

const tagOf = (kind: ServiceDelegationKind) => ipaObjectTag(objectOf(kind));

interface ServiceDelegationFindArgs {
  kind: ServiceDelegationKind;
  criteria: string;
}

interface ServiceDelegationFindResult {
  items: ServiceDelegation[];
  truncated: boolean;
}

interface ServiceDelegationRef {
  kind: ServiceDelegationKind;
  cn: string;
}

interface ServiceDelegationDetails extends ServiceDelegation {
  rights?: AttributeRights;
}

interface ServiceDelegationDeleteResult {
  deleted: string[];
  errors: { name: string; error: IpaRpcError }[];
}

interface ServiceDelegationMembersArgs extends ServiceDelegationRef {
  /** Principals (members) or delegation targets (rule targets). */
  values: string[];
}

export interface MemberChangeResult {
  completed: number;
  failed: FailedMember[];
}

interface PrincipalSearchArgs {
  criteria: string;
  sizeLimit: number;
  realm: string;
}

const memberChangeResult = (
  response: RpcEnvelope<{ completed?: number; failed?: unknown }>
): MemberChangeResult => ({
  completed: response.result.completed ?? 0,
  failed: failedMembersOf(response.result),
});

const serviceDelegationApi = api.injectEndpoints({
  endpoints: (build) => ({
    serviceDelegationFind: build.query<
      ServiceDelegationFindResult,
      ServiceDelegationFindArgs
    >({
      query: ({ kind, criteria }) =>
        getCommand({
          method: `${objectOf(kind)}_find`,
          // all entries (paginated client side), with the targets of rules
          params: [
            [criteria],
            kind === "rule"
              ? { sizelimit: 0, no_members: false }
              : { sizelimit: 0 },
          ],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<FindResult>) => ({
        items: response.result.result.map(apiToServiceDelegation),
        truncated: response.result.truncated,
      }),
      providesTags: (_result, _error, { kind }) => [tagOf(kind)],
    }),
    serviceDelegationShow: build.query<
      ServiceDelegationDetails,
      ServiceDelegationRef
    >({
      query: ({ kind, cn }) =>
        getCommand({
          method: `${objectOf(kind)}_show`,
          params: [[cn], { all: true, rights: true }],
        }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) => ({
        ...apiToServiceDelegation(response.result.result),
        rights: response.result.result.attributelevelrights as
          | AttributeRights
          | undefined,
      }),
      providesTags: (_result, _error, { kind }) => [tagOf(kind)],
    }),
    serviceDelegationAdd: build.mutation<string, ServiceDelegationRef>({
      query: ({ kind, cn }) =>
        getCommand({ method: `${objectOf(kind)}_add`, params: [[cn], {}] }),
      extraOptions: REJECT,
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        firstValue(response.result.result.cn),
      invalidatesTags: (_result, _error, { kind }) => [tagOf(kind)],
    }),
    serviceDelegationDelete: build.mutation<
      ServiceDelegationDeleteResult,
      { kind: ServiceDelegationKind; cns: string[] }
    >({
      query: ({ kind, cns }) =>
        getBatchCommand(
          cns.map(
            (cn): Command => ({
              method: `${objectOf(kind)}_del`,
              params: [[cn], {}],
            })
          )
        ),
      extraOptions: REJECT,
      transformResponse: (
        response: RpcEnvelope<BatchResult>,
        _meta,
        { cns }
      ) => {
        const outcome: ServiceDelegationDeleteResult = {
          deleted: [],
          errors: [],
        };
        const results = response.result?.results ?? [];
        cns.forEach((cn, idx) => {
          const error = getRpcError(results[idx]);
          if (error) {
            outcome.errors.push({ name: cn, error });
          } else {
            outcome.deleted.push(cn);
          }
        });
        return outcome;
      },
      // targets disappear from the rules that referenced them
      invalidatesTags: (_result, _error, { kind }) =>
        kind === "target" ? [tagOf("target"), tagOf("rule")] : [tagOf(kind)],
    }),
    serviceDelegationAddMember: build.mutation<
      MemberChangeResult,
      ServiceDelegationMembersArgs
    >({
      query: ({ kind, cn, values }) =>
        getCommand({
          method: `${objectOf(kind)}_add_member`,
          params: [[cn], { principal: values }],
        }),
      extraOptions: REJECT,
      transformResponse: memberChangeResult,
      invalidatesTags: (_result, _error, { kind }) => [tagOf(kind)],
    }),
    serviceDelegationRemoveMember: build.mutation<
      MemberChangeResult,
      ServiceDelegationMembersArgs
    >({
      query: ({ kind, cn, values }) =>
        getCommand({
          method: `${objectOf(kind)}_remove_member`,
          params: [[cn], { principal: values }],
        }),
      extraOptions: REJECT,
      transformResponse: memberChangeResult,
      invalidatesTags: (_result, _error, { kind }) => [tagOf(kind)],
    }),
    serviceDelegationRuleAddTarget: build.mutation<
      MemberChangeResult,
      { cn: string; values: string[] }
    >({
      query: ({ cn, values }) =>
        getCommand({
          method: "servicedelegationrule_add_target",
          params: [[cn], { servicedelegationtarget: values }],
        }),
      extraOptions: REJECT,
      transformResponse: memberChangeResult,
      invalidatesTags: [tagOf("rule")],
    }),
    serviceDelegationRuleRemoveTarget: build.mutation<
      MemberChangeResult,
      { cn: string; values: string[] }
    >({
      query: ({ cn, values }) =>
        getCommand({
          method: "servicedelegationrule_remove_target",
          params: [[cn], { servicedelegationtarget: values }],
        }),
      extraOptions: REJECT,
      transformResponse: memberChangeResult,
      invalidatesTags: [tagOf("rule")],
    }),
    /**
     * Principals that can be members: service principals and host
     * principals (`host/<fqdn>@<REALM>`) matching the criteria, limited
     * by the configured search size limit.
     */
    serviceDelegationPrincipalSearch: build.query<
      string[],
      PrincipalSearchArgs
    >({
      query: ({ criteria, sizeLimit }) =>
        getBatchCommand([
          {
            method: "service_find",
            params: [[criteria], { pkey_only: true, sizelimit: sizeLimit }],
          },
          {
            method: "host_find",
            params: [[criteria], { pkey_only: true, sizelimit: sizeLimit }],
          },
        ]),
      extraOptions: REJECT,
      transformResponse: (
        response: RpcEnvelope<BatchResult>,
        _meta,
        { realm }
      ) => {
        const [services, hosts] = response.result?.results ?? [];
        const servicePrincipals = (
          ((services as unknown as FindResult | undefined)?.result ??
            []) as Record<string, unknown>[]
        ).map((entry) =>
          firstValue(entry.krbcanonicalname ?? entry.krbprincipalname)
        );
        const hostPrincipals = (
          ((hosts as unknown as FindResult | undefined)?.result ??
            []) as Record<string, unknown>[]
        ).map((entry) => `host/${firstValue(entry.fqdn)}@${realm}`);
        return [...servicePrincipals, ...hostPrincipals].filter(
          (p) => p !== "" && !p.startsWith("host/@")
        );
      },
      providesTags: [ipaObjectTag("service"), ipaObjectTag("host")],
    }),
  }),
  overrideExisting: false,
});

export const {
  useServiceDelegationFindQuery,
  useServiceDelegationShowQuery,
  useServiceDelegationAddMutation,
  useServiceDelegationDeleteMutation,
  useServiceDelegationAddMemberMutation,
  useServiceDelegationRemoveMemberMutation,
  useServiceDelegationRuleAddTargetMutation,
  useServiceDelegationRuleRemoveTargetMutation,
  useServiceDelegationPrincipalSearchQuery,
} = serviceDelegationApi;
