/**
 * CA ACL endpoints (IPA object `caacl`).
 *
 * API commands (API.txt): caacl_find, caacl_show, caacl_add, caacl_mod,
 * caacl_del, caacl_enable, caacl_disable, caacl_add_{user,host,service,ca,
 * profile}, caacl_remove_{user,host,service,ca,profile}; candidates for the
 * member adder: user_find, group_find, host_find, hostgroup_find,
 * service_find, ca_find, certprofile_find.
 */
import {
  api,
  BatchRPCResponse,
  Command,
  getBatchCommand,
  getCommand,
  ipaObjectTag,
} from "./rpc";
import {
  apiToCaAcl,
  CaAcl,
  CaAclDraft,
  CaAclMemberType,
  MEMBER_TYPES,
  pkeyOfEntry,
} from "src/utils/caAclUtils";

interface CaAclList {
  caAcls: CaAcl[];
  truncated: boolean;
}

interface FindResult {
  result: {
    result: Record<string, unknown>[];
    count: number;
    truncated: boolean;
  };
}

interface ShowResult {
  result: { result: Record<string, unknown> };
}

interface CaAclAddPayload {
  cn: string;
  description?: string;
  ipacacategory?: "all";
}

interface CaAclSavePayload {
  cn: string;
  /** Changed fields for caacl_mod ("" unsets an attribute). */
  changes: Partial<CaAclDraft>;
  /** Members removed first (categories switched to "all"). */
  clearMembers?: Partial<Record<CaAclMemberType, string[]>>;
}

interface CaAclMembersPayload {
  cn: string;
  type: CaAclMemberType;
  members: string[];
}

interface CaAclAddMembersPayload extends CaAclMembersPayload {
  /** The category is "all" on the server: unset it before adding. */
  unsetCategory?: boolean;
}

interface CaAclCandidatesArgs {
  type: CaAclMemberType;
  searchValue: string;
  sizeLimit: number;
}

interface CaAclCandidates {
  names: string[];
  truncated: boolean;
}

/** caacl_remove_* commands that clear the given members (one per method). */
export const removeMembersCommands = (
  cn: string,
  members: Partial<Record<CaAclMemberType, string[]>>
): Command[] => {
  const byMethod = new Map<string, Record<string, string[]>>();
  for (const [type, names] of Object.entries(members) as [
    CaAclMemberType,
    string[],
  ][]) {
    if (!names || names.length === 0) continue;
    const method = MEMBER_TYPES[type].removeMethod;
    const options = byMethod.get(method) ?? {};
    options[type] = names;
    byMethod.set(method, options);
  }
  return Array.from(byMethod.entries()).map(([method, options]) => ({
    method,
    params: [[cn], options],
  }));
};

const caAclsApi = api.injectEndpoints({
  endpoints: (build) => ({
    /**
     * All CA ACLs matching the search (sizelimit 0, like the legacy search
     * facet; the page slices client side). The default attributes contain
     * name, status, description and categories; members are not returned.
     */
    caaclFind: build.query<CaAclList, { searchValue: string }>({
      query: ({ searchValue }) =>
        getCommand({
          method: "caacl_find",
          params: [[searchValue], { sizelimit: 0 }],
        }),
      transformResponse: (response: FindResult): CaAclList => ({
        caAcls: (response.result.result ?? []).map(apiToCaAcl),
        truncated: response.result.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("caacl")],
    }),
    /** One CA ACL with members and attribute level rights. */
    caaclShow: build.query<CaAcl, string>({
      query: (cn) =>
        getCommand({
          method: "caacl_show",
          params: [[cn], { all: true, rights: true }],
        }),
      transformResponse: (response: ShowResult): CaAcl =>
        apiToCaAcl(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [ipaObjectTag("caacl")],
    }),
    caaclAdd: build.mutation<ShowResult, CaAclAddPayload>({
      query: ({ cn, description, ipacacategory }) => {
        const options: Record<string, string> = {};
        if (description) options.description = description;
        if (ipacacategory) options.ipacacategory = ipacacategory;
        return getCommand({ method: "caacl_add", params: [[cn], options] });
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    /** One caacl_del per entry, so that the others are deleted on errors. */
    caaclDelete: build.mutation<BatchRPCResponse, string[]>({
      query: (cns) =>
        getBatchCommand(
          cns.map((cn) => ({ method: "caacl_del", params: [[cn], {}] }))
        ),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    caaclSetEnabled: build.mutation<
      BatchRPCResponse,
      { cns: string[]; enabled: boolean }
    >({
      query: ({ cns, enabled }) =>
        getBatchCommand(
          cns.map((cn) => ({
            method: enabled ? "caacl_enable" : "caacl_disable",
            params: [[cn], {}],
          }))
        ),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    /**
     * Save the settings form: members of categories switched to "all" are
     * removed first (legacy rule_association_table_field priority), then
     * caacl_mod applies the changed fields.
     */
    caaclSave: build.mutation<BatchRPCResponse, CaAclSavePayload>({
      query: ({ cn, changes, clearMembers }) => {
        const commands: Command[] = removeMembersCommands(
          cn,
          clearMembers ?? {}
        );
        if (Object.keys(changes).length > 0) {
          commands.push({ method: "caacl_mod", params: [[cn], changes] });
        }
        return getBatchCommand(commands);
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    /**
     * Add members. If the category is "all" on the server it is unset in
     * the same batch first (the server refuses members otherwise).
     */
    caaclAddMembers: build.mutation<BatchRPCResponse, CaAclAddMembersPayload>({
      query: ({ cn, type, members, unsetCategory }) => {
        const config = MEMBER_TYPES[type];
        const commands: Command[] = [];
        if (unsetCategory) {
          commands.push({
            method: "caacl_mod",
            params: [[cn], { [config.category]: "" }],
          });
        }
        commands.push({
          method: config.addMethod,
          params: [[cn], { [type]: members }],
        });
        return getBatchCommand(commands);
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    caaclRemoveMembers: build.mutation<BatchRPCResponse, CaAclMembersPayload>({
      query: ({ cn, type, members }) =>
        getBatchCommand(removeMembersCommands(cn, { [type]: members })),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [ipaObjectTag("caacl")],
    }),
    /** Candidates for the member adder (configured search size limit). */
    caaclMemberCandidates: build.query<CaAclCandidates, CaAclCandidatesArgs>({
      query: ({ type, searchValue, sizeLimit }) =>
        getCommand({
          method: MEMBER_TYPES[type].findMethod,
          params: [[searchValue], { pkey_only: true, sizelimit: sizeLimit }],
        }),
      transformResponse: (
        response: FindResult,
        _meta,
        args
      ): CaAclCandidates => ({
        names: (response.result.result ?? [])
          .map((entry) => pkeyOfEntry(args.type, entry))
          .filter((name) => name !== ""),
        truncated: response.result.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
    }),
  }),
  overrideExisting: false,
});

export const {
  useCaaclFindQuery,
  useCaaclShowQuery,
  useCaaclAddMutation,
  useCaaclDeleteMutation,
  useCaaclSetEnabledMutation,
  useCaaclSaveMutation,
  useCaaclAddMembersMutation,
  useCaaclRemoveMembersMutation,
  useLazyCaaclMemberCandidatesQuery,
} = caAclsApi;
