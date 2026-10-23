import {
  api,
  Command,
  getBatchCommand,
  getCommand,
  BatchRPCResponse,
  FindRPCResponse,
  ipaObjectTag,
} from "./rpc";
import {
  apiToSelinuxUserMapDetails,
  SelinuxMemberType,
  SelinuxUserMapDetails,
  SelinuxUserMapForm,
} from "src/utils/selinuxUserMapUtils";
import { getBatchRpcErrors, IpaRpcError } from "./rpcErrors";

/**
 * SELinux user map-related endpoints
 *
 * API commands:
 * - selinuxusermap_find:    https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_find.html
 * - selinuxusermap_show:    https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_show.html
 * - selinuxusermap_add:     https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_add.html
 * - selinuxusermap_mod:     https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_mod.html
 * - selinuxusermap_del:     https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_del.html
 * - selinuxusermap_enable:  https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_enable.html
 * - selinuxusermap_disable: https://freeipa.readthedocs.io/en/latest/api/selinuxusermap_disable.html
 * - selinuxusermap_add_user / _remove_user (user, group)
 * - selinuxusermap_add_host / _remove_host (host, hostgroup)
 *
 * The API version is set by the central baseQuery.
 */

const TAG = ipaObjectTag("selinuxusermap");

interface SelinuxUserMapsFullDataPayload {
  searchValue: string;
  /** @deprecated ignored, the baseQuery sets the API version */
  apiVersion?: string;
  sizelimit: number;
  startIdx: number;
  stopIdx: number;
}

interface FindSelinuxUserMapArgs {
  cn: string[];
}

interface SelinuxUserMapAddPayload {
  cn: string;
  ipaselinuxuser: string;
}

/** Save of the details page: `_mod`, then member removals. */
interface SelinuxUserMapSavePayload {
  cn: string;
  changes: Partial<SelinuxUserMapForm>;
  /** Members to remove because the user category becomes "all". */
  removeUsers?: { user: string[]; group: string[] };
  /** Members to remove because the host category becomes "all". */
  removeHosts?: { host: string[]; hostgroup: string[] };
}

/** Outcome of a save whose `_mod` succeeded. */
interface SelinuxUserMapSaveResult {
  /** Errors of the member removals that followed. */
  removalErrors: IpaRpcError[];
}

interface SelinuxUserMapMembersPayload {
  cn: string;
  type: SelinuxMemberType;
  members: string[];
  /**
   * Add only: the category was switched to "specified" but not saved yet;
   * unset it first (legacy rule_association_table add).
   */
  unsetCategory?: boolean;
}

/** Things that can be searched for the member adders and the HBAC rule select. */
type SelinuxSearchType = SelinuxMemberType | "hbacrule";

interface SelinuxSearchPayload {
  type: SelinuxSearchType;
  criteria: string;
  sizelimit: number;
}

interface SelinuxSearchResult {
  names: string[];
  truncated: boolean;
}

const FIND_COMMAND: Record<SelinuxSearchType, [string, string]> = {
  user: ["user_find", "uid"],
  group: ["group_find", "cn"],
  host: ["host_find", "fqdn"],
  hostgroup: ["hostgroup_find", "cn"],
  hbacrule: ["hbacrule_find", "cn"],
};

const memberCommand = (
  action: "add" | "remove",
  type: SelinuxMemberType
): string =>
  `selinuxusermap_${action}_${type === "user" || type === "group" ? "user" : "host"}`;

const categoryOf = (type: SelinuxMemberType) =>
  type === "user" || type === "group" ? "usercategory" : "hostcategory";

const extendedApi = api.injectEndpoints({
  endpoints: (build) => ({
    getSelinuxUserMapsFullData: build.query<
      BatchRPCResponse,
      SelinuxUserMapsFullDataPayload
    >({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const { searchValue, sizelimit, startIdx, stopIdx } = payloadData;

        const findCommand: Command = {
          method: "selinuxusermap_find",
          params: [[searchValue], { pkey_only: true, sizelimit: sizelimit }],
        };

        const findResult = await fetchWithBQ(getCommand(findCommand));

        if (findResult.error) {
          return { error: findResult.error };
        }

        const findResponse = findResult.data as FindRPCResponse;
        const ids: string[] = [];
        const totalCount = findResponse.result.result.length as number;

        for (let i = startIdx; i < totalCount && i < stopIdx; i++) {
          const item = findResponse.result.result[
            i
          ] as unknown as FindSelinuxUserMapArgs;
          ids.push(item.cn[0]);
        }

        const showCommands: Command[] = ids.map((id) => ({
          method: "selinuxusermap_show",
          params: [[id], {}],
        }));

        const showResult = await fetchWithBQ(getBatchCommand(showCommands));

        if (showResult.error) {
          return { error: showResult.error };
        }

        const response = showResult.data as BatchRPCResponse;
        if (response) {
          response.result.totalCount = totalCount;
        }

        return { data: response };
      },
      providesTags: [TAG],
    }),
    addSelinuxUserMap: build.mutation<
      FindRPCResponse,
      SelinuxUserMapAddPayload
    >({
      query: (payload) =>
        getCommand({
          method: "selinuxusermap_add",
          params: [[payload.cn], { ipaselinuxuser: payload.ipaselinuxuser }],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [TAG],
    }),

    deleteSelinuxUserMaps: build.mutation<BatchRPCResponse, string[]>({
      query: (payload) => {
        const commands: Command[] = payload.map((id) => ({
          method: "selinuxusermap_del",
          params: [[id], {}],
        }));

        return getBatchCommand(commands);
      },
      invalidatesTags: [TAG],
    }),

    enableSelinuxUserMaps: build.mutation<BatchRPCResponse, string[]>({
      query: (ids) => {
        const commands: Command[] = ids.map((id) => ({
          method: "selinuxusermap_enable",
          params: [[id], {}],
        }));

        return getBatchCommand(commands);
      },
      invalidatesTags: [TAG],
    }),

    disableSelinuxUserMaps: build.mutation<BatchRPCResponse, string[]>({
      query: (ids) => {
        const commands: Command[] = ids.map((id) => ({
          method: "selinuxusermap_disable",
          params: [[id], {}],
        }));

        return getBatchCommand(commands);
      },
      invalidatesTags: [TAG],
    }),

    /** Details of one map (`selinuxusermap_show --all --rights`). */
    selinuxUserMapShow: build.query<SelinuxUserMapDetails, string>({
      query: (cn) =>
        getCommand({
          method: "selinuxusermap_show",
          params: [[cn], { all: true, rights: true }],
        }),
      transformResponse: (response: FindRPCResponse) =>
        apiToSelinuxUserMapDetails(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [TAG],
    }),

    /**
     * Save the details form. The legacy facet removed the members of a
     * category switched to "all" before `selinuxusermap_mod` in one batch,
     * so a failing mod (e.g. HBAC rule and categories are mutually
     * exclusive) lost the members. The server accepts category "all" while
     * members exist, so here the mod runs first and the members are only
     * removed after it succeeded.
     */
    selinuxUserMapSave: build.mutation<
      SelinuxUserMapSaveResult,
      SelinuxUserMapSavePayload
    >({
      async queryFn(payload, _api, _extraOptions, fetchWithBQ) {
        const { cn, changes, removeUsers, removeHosts } = payload;
        if (Object.keys(changes).length > 0) {
          const mod = await fetchWithBQ(
            getCommand({
              method: "selinuxusermap_mod",
              params: [[cn], { ...changes }],
            })
          );
          if (mod.error) return { error: mod.error };
        }
        const removals: Command[] = [];
        if (
          removeUsers &&
          removeUsers.user.length + removeUsers.group.length > 0
        ) {
          removals.push({
            method: "selinuxusermap_remove_user",
            params: [[cn], { ...removeUsers }],
          });
        }
        if (
          removeHosts &&
          removeHosts.host.length + removeHosts.hostgroup.length > 0
        ) {
          removals.push({
            method: "selinuxusermap_remove_host",
            params: [[cn], { ...removeHosts }],
          });
        }
        if (removals.length === 0) return { data: { removalErrors: [] } };
        const batch = await fetchWithBQ(getBatchCommand(removals));
        if (batch.error) return { error: batch.error };
        return { data: { removalErrors: getBatchRpcErrors(batch.data) } };
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [TAG],
    }),

    /** Add users, groups, hosts or host groups (one batch). */
    selinuxUserMapAddMembers: build.mutation<
      BatchRPCResponse,
      SelinuxUserMapMembersPayload
    >({
      query: ({ cn, type, members, unsetCategory }) => {
        const commands: Command[] = [];
        if (unsetCategory) {
          commands.push({
            method: "selinuxusermap_mod",
            params: [[cn], { [categoryOf(type)]: "" }],
          });
        }
        commands.push({
          method: memberCommand("add", type),
          params: [[cn], { [type]: members }],
        });
        return getBatchCommand(commands);
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [TAG],
    }),

    /** Remove users, groups, hosts or host groups. */
    selinuxUserMapRemoveMembers: build.mutation<
      FindRPCResponse,
      SelinuxUserMapMembersPayload
    >({
      query: ({ cn, type, members }) =>
        getCommand({
          method: memberCommand("remove", type),
          params: [[cn], { [type]: members }],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [TAG],
    }),

    /**
     * Names of users, groups, hosts, host groups or HBAC rules matching a
     * filter (member adders, HBAC rule select). Uses the configured search
     * size limit; truncation is reported by the baseQuery.
     */
    selinuxSearchNames: build.query<SelinuxSearchResult, SelinuxSearchPayload>({
      query: ({ type, criteria, sizelimit }) =>
        getCommand({
          method: FIND_COMMAND[type][0],
          params: [[criteria], { pkey_only: true, sizelimit }],
        }),
      transformResponse: (
        response: FindRPCResponse,
        _meta,
        { type }: SelinuxSearchPayload
      ) => {
        const attribute = FIND_COMMAND[type][1];
        const entries = (response.result.result ?? []) as unknown as Record<
          string,
          unknown
        >[];
        const names = entries
          .map((entry) => {
            const value = entry[attribute];
            return Array.isArray(value) ? String(value[0]) : String(value);
          })
          .filter((name) => name !== "" && name !== "undefined");
        return { names, truncated: !!response.result.truncated };
      },
      extraOptions: { rejectRpcErrors: true },
    }),
  }),
  overrideExisting: false,
});

export const {
  useGetSelinuxUserMapsFullDataQuery,
  useAddSelinuxUserMapMutation,
  useDeleteSelinuxUserMapsMutation,
  useEnableSelinuxUserMapsMutation,
  useDisableSelinuxUserMapsMutation,
  useSelinuxUserMapShowQuery,
  useSelinuxUserMapSaveMutation,
  useSelinuxUserMapAddMembersMutation,
  useSelinuxUserMapRemoveMembersMutation,
  useLazySelinuxSearchNamesQuery,
} = extendedApi;
