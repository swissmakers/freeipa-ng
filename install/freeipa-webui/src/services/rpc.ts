import { ipaPrimaryKey } from "src/utils/selectedPerPage";
/* eslint-disable @typescript-eslint/no-explicit-any */
// RTK Query
import { createApi, FetchBaseQueryError } from "@reduxjs/toolkit/query/react";
// Central baseQuery (API version, session expiry, truncation, errors)
import { ipaBaseQuery } from "./ipaBaseQuery";
import {
  fqdnType,
  Metadata,
  servicesType,
  UIDType,
  cnType,
  roleType,
  sudoCmdType,
  automemberType,
} from "../utils/datatypes/globalDataTypes";

interface ShowRPCResponse {
  error: string;
  id: string;
  principal?: string;
  version?: string;
  result: Record<string, unknown>;
}

export interface BatchResult {
  result: Record<string, unknown>;
  count: number;
  truncated: boolean;
  summary: string;
  error: string | ErrorResult;
}

export interface BatchResponse {
  result: {
    results: BatchResult[];
  };
  error: string | ErrorResult;
  id: string;
  principal: string;
  version: string;
}

export interface ErrorResult {
  status: string;
  code: number;
  message: string;
  data: {
    name: string;
    attr: string;
    value: string;
  };
  name: string;
}

export interface KwError {
  type: "error";
  error: string;
  error_code: number;
  error_name: string;
  error_kw: {
    reason: string;
  };
}

export type ErrorRPCResponse = {
  result: null;
  error: ErrorResult;
  id: null;
  principal: string;
  version: string;
};

export type ValidResponse<T> = {
  result: T;
  error: null;
  id: null;
  principal: string;
  version: string;
};

// 'FindRPCResponse' type
//   - Has 'result' > 'result' structure
export interface FindRPCResponse {
  error: string | ErrorResult;
  id: string;
  principal: string;
  version: string;
  result: {
    result: Record<string, unknown>; // General object type
    count: number;
    truncated: boolean;
    summary: string;
  };
}

// 'BatchRPCResponse' type
//   - Has 'result' > 'results' > 'result' structure
//   - More data under 'result'
export interface BatchRPCResponse {
  error: string;
  id: string;
  principal: string;
  version: string;
  result: {
    count: number;
    totalCount: number;
    /** The `<obj>_find` behind a list was truncated by the size limit. */
    truncated?: boolean;
    results: {
      result: Record<string, unknown>; // General object type
      truncated: boolean;
      summary: string;
    };
  };
}

interface ListResponse {
  list: string[];
  count: number;
  truncated?: boolean;
}

export interface Command {
  method: string;
  params: any[];
}

export const SUMMARY_LIMIT = 100;

// Bound the cost of loading list columns. Larger directories use the paged path.
export async function findSummaries(
  command: Command,
  queryApi: Parameters<typeof ipaBaseQuery>[1]
) {
  const [args, options] = command.params;
  const response = await ipaBaseQuery(
    getCommand({
      method: command.method,
      params: [
        args,
        { ...options, pkey_only: false, sizelimit: SUMMARY_LIMIT },
      ],
    }),
    queryApi,
    { suppressTruncationWarning: true, rejectRpcErrors: true }
  );
  if (response.error) return { error: response.error };
  const data = response.data as FindRPCResponse;
  if (data.result.truncated) return undefined;
  return { data };
}

// Basic Payload for getting lists of entries
export interface GenericPayload {
  listSummary?: boolean;
  userFilters?: { nsaccountlock?: boolean; ou?: string; title?: string };
  method: string;
  searchValue: string;
  /**
   * `sizelimit` of the find command. 0 = unlimited (paginated main pages,
   * like the legacy search facets); omit it to apply the server's configured
   * search size limit (adders/selectors). Truncated results are reported by
   * the baseQuery.
   */
  sizeLimit?: number;
  /** @deprecated ignored: the baseQuery sets the server's API version. */
  apiVersion?: string;
  user?: string;
  no_user?: string;
  startIdx: number;
  stopIdx: number;
  cn?: string;
  description?: string;
  timelimit?: number;
  objName?: string;
  objAttr?: string;
  sudocmd?: string;
  entryType?:
    | "user"
    | "stage"
    | "preserved"
    | "host"
    | "service"
    | "group"
    | "hostgroup"
    | "netgroup"
    | "usergroup"
    | "role"
    | "hbacrule"
    | "hbacsvc"
    | "hbacsvcgroup"
    | "sudorule"
    | "sudocmd"
    | "sudocmdgroup"
    | "idview"
    | "idoverrideuser"
    | "idoverridegroup"
    | "automember";
}

export interface GetEntriesPayload {
  idList: string[];
  /** @deprecated ignored: the baseQuery sets the server's API version. */
  apiVersion?: string;
  entryType?: "user" | "group" | "host" | "hostgroup" | "netgroup";
}

export interface MemberPayload {
  entryName: string;
  idsToAdd: string[];
  entityType: string;
}

// Body data to perform the calls.
// The API `version` of every command is set centrally by ipaBaseQuery
// (detected from the server); a `version` given here is replaced.
export const getCommand = (commandData: Command) => {
  const payloadWithParams = {
    url: "ipa/session/json",
    method: "POST",
    body: {
      method: commandData.method,
      params: commandData.params,
    },
  };
  return payloadWithParams;
};

/**
 * Batch of commands. The second argument is ignored and only kept for
 * source compatibility: ipaBaseQuery sets the server's API version.
 */
export const getBatchCommand = (
  commandData: Command[],
  _apiVersion?: string // eslint-disable-line @typescript-eslint/no-unused-vars
) => {
  const payloadBatchParams = {
    url: "ipa/session/json",
    method: "POST",
    body: {
      method: "batch",
      params: [commandData, {}],
    },
  };
  return payloadBatchParams;
};

/**
 * Cache tags. Every IPA object (e.g. "user", "vault", "caacl") has its own
 * tag `{ type: "IpaObject", id: "<object>" }`:
 *   providesTags: [ipaObjectTag("vault")]
 *   invalidatesTags: [ipaObjectTag("vault")]
 * The generic mutations below invalidate the tag of the object their
 * command belongs to (`vault_mod` -> "vault") automatically.
 */
export const IPA_OBJECT_TAG = "IpaObject" as const;
export const ipaObjectTag = (objectName: string) => ({
  type: IPA_OBJECT_TAG,
  id: objectName,
});
/** "vault_add_member" -> "vault", "user_mod" -> "user" */
export const objectOfCommand = (method: string) =>
  method.replace(/\/\d+$/, "").split("_")[0];

const tagsOfCommands = (commands: Command | Command[] | void) =>
  (Array.isArray(commands) ? commands : commands ? [commands] : [])
    .filter((c) => typeof c?.method === "string")
    .map((c) => ipaObjectTag(objectOfCommand(c.method)));

// Endpoints that will be called from anywhere in the application.
// Two types:
//   - Queries: https://redux-toolkit.js.org/rtk-query/usage/queries
//   - Mutations: https://redux-toolkit.js.org/rtk-query/usage/mutations
// Endpoints can perform individual calls (e.g: `simpleCommand`), multiple commands
//   (e.g: `batchCommand`), and multiple commands executed sequentially in a single
//   endpoint (e.g: `gettingUser`)
export const api = createApi({
  reducerPath: "api",
  baseQuery: ipaBaseQuery,
  // Cache policy of the existing pages: data of unmounted components is
  // dropped (they fetch again when mounted) and a new subscriber does not
  // refetch an entry other components use (a global refetch-on-mount made
  // open dual lists lose their selection). Freshness while mounted comes
  // from the tags below: mutations invalidate the IPA objects they change.
  // Endpoints with correct tags may opt into caching (keepUnusedDataFor).
  keepUnusedDataFor: 0,
  tagTypes: [
    IPA_OBJECT_TAG,
    "ObjectMetadata",
    "FullUser",
    "RadiusServer",
    "IdpServer",
    "CertificateAuthority",
    "ActiveUsers",
    "Hosts",
    "CertProfile",
    "DNSZones",
    "FullHost",
    "FullService",
    "FullUserGroup",
    "FullHBACRule",
    "FullHBACService",
    "FullHBACServiceGrp",
    "FullHostGroup",
    "FullNetgroup",
    "FullIDView",
    "FullIDViewHosts",
    "FullIDViewHostgroups",
    "FullSudoRule",
    "FullSudoCmdGroup",
    "FullSudoCmd",
    "FullConfig",
    "FullOverrideUser",
    "FullOverrideGroup",
    "FullAutomember",
  ],
  endpoints: (build) => ({
    simpleMutCommand: build.mutation<
      FindRPCResponse | BatchRPCResponse,
      Command
    >({
      query: (payloadData: Command) => getCommand(payloadData),
      invalidatesTags: (_result, _error, arg) => tagsOfCommands(arg),
    }),
    batchCommand: build.query<BatchRPCResponse, Command[] | void>({
      query: (payloadData: Command[]) => getBatchCommand(payloadData),
      providesTags: (_result, _error, arg) => tagsOfCommands(arg),
    }),
    batchMutCommand: build.mutation<BatchRPCResponse, Command[] | void>({
      query: (payloadData: Command[]) => getBatchCommand(payloadData),
      invalidatesTags: (_result, _error, arg) => tagsOfCommands(arg),
    }),
    getObjectMetadata: build.query<Metadata, void>({
      query: () => {
        return getCommand({
          method: "json_metadata",
          params: [
            [],
            {
              object: "all",
            },
          ],
        });
      },
      transformResponse: (response: ShowRPCResponse): Metadata =>
        response.result,
      providesTags: ["ObjectMetadata"],
      keepUnusedDataFor: 3600,
    }),
    // Basic find/show query: Hosts, Services, ...
    gettingGeneric: build.query<
      BatchRPCResponse,
      Omit<GenericPayload, "method">
    >({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const {
          searchValue,
          sizeLimit,
          user,
          no_user,
          startIdx,
          stopIdx,
          cn,
          description,
          sudocmd,
          timelimit,
          objAttr,
        } = payloadData;
        let objName = payloadData.objName;

        // startIdx cannot contain negative values
        const startIdxValue = Math.max(startIdx, 0);

        if (objAttr === undefined || objName === undefined) {
          return {
            error: {
              status: "CUSTOM_ERROR",
              data: "",
              error: "Missing required param",
            } as FetchBaseQueryError,
          };
        }

        // Prepare search parameters
        const params = {
          pkey_only: true,
          sizelimit: sizeLimit,
        };

        const onlyActive =
          objName === "user" &&
          payloadData.userFilters?.nsaccountlock === false;
        if (objName === "user" && payloadData.userFilters) {
          const { ou, title, nsaccountlock } = payloadData.userFilters;
          if (ou) params["ou"] = ou;
          if (title) params["title"] = title;
          if (nsaccountlock) params["nsaccountlock"] = true;
          // Older accounts can lack nsAccountLock altogether.
          if (onlyActive) {
            params.pkey_only = false;
            params["no_members"] = true;
          }
        }
        if (timelimit) {
          params["timelimit"] = timelimit;
        }

        if (
          objName === "group" ||
          objName === "netgroup" ||
          objName === "hostgroup"
        ) {
          if (user !== undefined) {
            params["user"] = user;
          } else if (no_user !== undefined) {
            params["no_user"] = no_user;
          }
        }

        if (objName === "preserved") {
          params["preserved"] = true;
          objName = "user";
        }

        if (
          objName === "role" ||
          objName === "sudorule" ||
          objName === "sudocmdgroup" ||
          objName === "idview"
        ) {
          if (cn) {
            params["cn"] = cn;
          }
          if (description) {
            params["description"] = description;
          }
        }

        if (objName === "hbacrule" || objName === "hbacsvc") {
          if (description) {
            params["description"] = description;
          }
        }

        if (objName === "hbacsvcgroup") {
          if (description) {
            params["description"] = description;
          }
        }

        if (objName === "sudocmd") {
          if (sudocmd) {
            params["sudocmd"] = sudocmd;
          }
          if (description) {
            params["description"] = description;
          }
        }

        // Prevent searchValue to be null
        let parsedSearchValue = searchValue;
        if (searchValue === null || searchValue === undefined) {
          parsedSearchValue = "";
        }

        // Prepare payload
        const payloadDataIds: Command = {
          method: objName + "_find",
          params: [[parsedSearchValue], params],
        };

        const summaries =
          payloadData.listSummary &&
          startIdxValue < SUMMARY_LIMIT &&
          sizeLimit === 0 &&
          (objName === "user" || objName === "group")
            ? await findSummaries(
                {
                  method: payloadDataIds.method,
                  params: [
                    [parsedSearchValue],
                    { ...params, no_members: true },
                  ],
                },
                _queryApi
              )
            : undefined;

        const getGroupIDsResult =
          summaries ?? (await fetchWithBQ(getCommand(payloadDataIds)));
        // Return possible errors
        if (getGroupIDsResult.error) {
          return { error: getGroupIDsResult.error as FetchBaseQueryError };
        }
        // If no error: cast and assign 'uids'
        const idResponseData = getGroupIDsResult.data as FindRPCResponse;
        const ids: string[] = [];
        const entries = idResponseData.result.result as unknown as {
          nsaccountlock?: boolean;
        }[];
        const matches: unknown[] = onlyActive
          ? entries.filter((entry) => !entry.nsaccountlock)
          : entries;
        const itemsCount = matches.length;
        if (
          summaries ||
          onlyActive ||
          !itemsCount ||
          startIdxValue >= itemsCount
        ) {
          const results = matches
            .slice(startIdxValue, stopIdx)
            .map((result) => ({ result, error: null }));
          return {
            data: {
              ...idResponseData,
              result: {
                count: results.length,
                totalCount: itemsCount,
                truncated: idResponseData.result.truncated,
                results,
              },
            } as unknown as BatchRPCResponse,
          };
        }
        for (let i = startIdxValue; i < itemsCount && i < stopIdx; i++) {
          let id;
          if (objName === "host") {
            id = matches[i] as fqdnType;
          } else if (objName === "service") {
            id = matches[i] as servicesType;
          } else if (objName === "user" || objName === "stageuser") {
            id = matches[i] as UIDType;
          } else if (
            // CN types
            objName === "group" ||
            objName === "netgroup" ||
            objName === "hostgroup" ||
            objName === "idview" ||
            objName === "hbacrule" ||
            objName === "hbacsvc" ||
            objName === "hbacsvcgroup" ||
            objName === "sudorule" ||
            objName === "sudocmdgroup"
          ) {
            id = matches[i] as cnType;
          } else if (objName === "role") {
            id = matches[i] as roleType;
          } else if (objName === "sudocmd") {
            id = matches[i] as sudoCmdType;
          } else {
            // Unknown, should never happen
            return {
              error: {
                status: "CUSTOM_ERROR",
                data: "",
                error: "Unknown object name " + objName,
              } as FetchBaseQueryError,
            };
          }

          if (id !== undefined) {
            ids.push(ipaPrimaryKey(id[objAttr]));
          }
        }

        // 2ND CALL - GET PARTIAL INFO
        // Prepare payload
        let payloadDataBatch: Command[] = [];
        if (objName === "idview") {
          // There is no "no_members" param
          payloadDataBatch = ids.map((name) => ({
            method: objName + "_show",
            params: [[name], {}],
          }));
        } else {
          payloadDataBatch = ids.map((name) => ({
            method: objName + "_show",
            params: [[name], { no_members: true }],
          }));
        }

        // Make call using 'fetchWithBQ'
        const partialInfoResult = await fetchWithBQ(
          getBatchCommand(payloadDataBatch as Command[])
        );

        const response = partialInfoResult.data as BatchRPCResponse;
        if (response) {
          response.result.totalCount = itemsCount;
          response.result.truncated = idResponseData.result.truncated;
        }

        // Return results
        return response
          ? { data: response }
          : {
              error: partialInfoResult.error as unknown as FetchBaseQueryError,
            };
      },
      providesTags: (_result, _error, arg) =>
        arg.objName ? [ipaObjectTag(arg.objName)] : [],
    }),
    // Refresh entries by search value (mutation instead of query)
    searchEntries: build.mutation<BatchRPCResponse, GenericPayload>({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const { searchValue, sizeLimit, startIdx, stopIdx, entryType } =
          payloadData;

        // Prepare search parameters
        const params = {
          pkey_only: true,
          sizelimit: sizeLimit,
          all: true,
        };

        let method = "";
        let show_method = "";
        if (entryType === "user") {
          method = "user_find";
          show_method = "user_show";
        } else if (entryType === "stage") {
          method = "stageuser_find";
          show_method = "stageuser_show";
        } else if (entryType === "preserved") {
          method = "user_find";
          show_method = "user_show";
          params["preserved"] = true;
        } else if (entryType === "host") {
          method = "host_find";
          show_method = "host_show";
        } else if (entryType === "service") {
          method = "service_find";
          show_method = "service_show";
        } else if (entryType === "hostgroup") {
          method = "hostgroup_find";
          show_method = "hostgroup_show";
        } else if (entryType === "usergroup") {
          method = "group_find";
          show_method = "group_show";
        } else if (entryType === "netgroup") {
          method = "netgroup_find";
          show_method = "netgroup_show";
        } else if (entryType === "hbacrule") {
          method = "hbacrule_find";
          show_method = "hbacrule_show";
        } else if (entryType === "hbacsvc") {
          method = "hbacsvc_find";
          show_method = "hbacsvc_show";
        } else if (entryType === "hbacsvcgroup") {
          method = "hbacsvcgroup_find";
          show_method = "hbacsvcgroup_show";
        } else if (entryType === "idview") {
          method = "idview_find";
          show_method = "idview_show";
        } else if (entryType === "sudocmd") {
          method = "sudocmd_find";
          show_method = "sudocmd_show";
        } else if (entryType === "sudocmdgroup") {
          method = "sudocmdgroup_find";
          show_method = "sudocmdgroup_show";
        } else if (entryType === "sudorule") {
          method = "sudorule_find";
          show_method = "sudorule_show";
        } else if (entryType === "automember") {
          method = "automember_find";
          show_method = "automember_show";
        }

        // Prepare payload
        const payloadDataIds: Command = {
          method: method,
          params: [[searchValue], params],
        };

        // Make call using 'fetchWithBQ'
        const getGroupIDsResult = await fetchWithBQ(getCommand(payloadDataIds));
        // Return possible errors
        if (getGroupIDsResult.error) {
          return { error: getGroupIDsResult.error as FetchBaseQueryError };
        }
        // If no error: cast and assign 'ids'
        const responseData = getGroupIDsResult.data as FindRPCResponse;

        const ids: string[] = [];
        const itemsCount = responseData.result.result.length as number;
        for (let i = startIdx; i < itemsCount && i < stopIdx; i++) {
          if (
            entryType === "user" ||
            entryType === "stage" ||
            entryType === "preserved"
          ) {
            const userId = responseData.result.result[i] as UIDType;
            const { uid } = userId;
            ids.push(uid[0] as string);
          } else if (entryType === "host") {
            const hostId = responseData.result.result[i] as fqdnType;
            const { fqdn } = hostId;
            ids.push(fqdn[0] as string);
          } else if (entryType === "service") {
            const serviceId = responseData.result.result[i] as servicesType;
            const { krbprincipalname } = serviceId;
            ids.push(krbprincipalname[0] as string);
          } else if (entryType === "sudocmd") {
            const sudoCmd = responseData.result.result[i] as sudoCmdType;
            const { sudocmd } = sudoCmd;
            ids.push(sudocmd[0] as string);
          } else if (
            entryType === "usergroup" ||
            entryType === "hostgroup" ||
            entryType === "netgroup" ||
            entryType === "hbacrule" ||
            entryType === "hbacsvc" ||
            entryType === "hbacsvcgroup" ||
            entryType === "sudocmdgroup" ||
            entryType === "idview" ||
            entryType === "sudorule"
          ) {
            const groupId = responseData.result.result[i] as cnType;
            const { cn } = groupId;
            ids.push(cn[0] as string);
          } else if (entryType === "automember") {
            const automemberId = responseData.result.result[
              i
            ] as automemberType;
            const { cn } = automemberId;
            ids.push(cn[0] as string);
          }
        }

        // 2ND CALL - GET PARTIAL INFO
        // Prepare payload
        let payloadDataBatch: Command[] = [];
        if (entryType === "idview") {
          // There is no "no_members" param
          payloadDataBatch = ids.map((id) => ({
            method: show_method,
            params: [[id], {}],
          }));
        } else {
          payloadDataBatch = ids.map((id) => ({
            method: show_method,
            params: [[id], { no_members: true }],
          }));
        }

        // Make call using 'fetchWithBQ'
        const partialInfoResult = await fetchWithBQ(
          getBatchCommand(payloadDataBatch as Command[])
        );

        const response = partialInfoResult.data as BatchRPCResponse;
        if (response) {
          response.result.totalCount = itemsCount;
          response.result.truncated = responseData.result.truncated;
        }

        // Return results
        return response
          ? { data: response }
          : {
              error: partialInfoResult.error as unknown as FetchBaseQueryError,
            };
      },
    }),
    // Take a list of ID's and get the full entries
    getEntries: build.mutation<BatchRPCResponse, GetEntriesPayload>({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const { idList, entryType } = payloadData;

        let show_method = "";
        if (entryType === "user") {
          show_method = "user_show";
        } else if (entryType === "host") {
          show_method = "host_show";
        } else if (entryType === "hostgroup") {
          show_method = "hostgroup_show";
        } else {
          // user group
          show_method = "group_show";
        }

        const payloadDataBatch: Command[] = idList.map((id) => ({
          method: show_method,
          params: [[id], { no_members: true }],
        }));

        // Make call using 'fetchWithBQ'
        const partialInfoResult = await fetchWithBQ(
          getBatchCommand(payloadDataBatch as Command[])
        );

        const response = partialInfoResult.data as BatchRPCResponse;
        if (response) {
          response.result.totalCount = idList.length;
        }

        // Return results
        return response
          ? { data: response }
          : {
              error: partialInfoResult.error as unknown as FetchBaseQueryError,
            };
      },
    }),
    getIDList: build.mutation<ListResponse, GenericPayload>({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const { searchValue, sizeLimit, startIdx, stopIdx, entryType } =
          payloadData;

        // Prepare search parameters
        const params = {
          pkey_only: true,
          sizelimit: sizeLimit,
          all: true,
        };

        let method = "";
        if (entryType === "user") {
          method = "user_find";
        } else if (entryType === "stage") {
          method = "stageuser_find";
        } else if (entryType === "preserved") {
          method = "user_find";
          params["preserved"] = true;
        } else if (entryType === "host") {
          method = "host_find";
        } else if (entryType === "hostgroup") {
          method = "hostgroup_find";
        } else if (entryType === "group") {
          method = "group_find";
        } else if (entryType === "netgroup") {
          method = "netgroup_find";
        } else if (entryType === "service") {
          method = "service_find";
        } else if (entryType === "hbacsvc") {
          method = "hbacsvc_find";
        } else if (entryType === "hbacsvcgroup") {
          method = "hbacsvcgroup_find";
        } else if (entryType === "sudorule") {
          method = "sudorule_find";
        } else if (entryType === "sudocmd") {
          method = "sudocmd_find";
        } else if (entryType === "sudocmdgroup") {
          method = "sudocmdgroup_find";
        } else if (entryType === "automember") {
          method = "automember_find";
        } else {
          return {
            error: {
              status: "CUSTOM_ERROR",
              data: "",
              error: "Unknown entry type",
            } as FetchBaseQueryError,
          };
        }

        // Prepare payload
        const payloadDataIds: Command = {
          method: method,
          params: [[searchValue], params],
        };

        // Make call using 'fetchWithBQ'
        const getGroupIDsResult = await fetchWithBQ(getCommand(payloadDataIds));
        // Return possible errors
        if (getGroupIDsResult.error) {
          return {
            error: {
              status: "CUSTOM_ERROR",
              data: "",
              error: "Failed to search for entries",
            } as FetchBaseQueryError,
          };
        }
        // If no error: cast and assign 'ids'
        const responseData = getGroupIDsResult.data as FindRPCResponse;

        const ids: string[] = [];
        const itemsCount = responseData.result.result.length as number;
        for (let i = startIdx; i < itemsCount && i < stopIdx; i++) {
          if (entryType === "user") {
            const userId = responseData.result.result[i] as UIDType;
            const { uid } = userId;
            ids.push(uid[0] as string);
          } else if (entryType === "host") {
            const hostId = responseData.result.result[i] as fqdnType;
            const { fqdn } = hostId;
            ids.push(fqdn[0] as string);
          } else if (entryType === "service") {
            const serviceId = responseData.result.result[i] as servicesType;
            const { krbprincipalname } = serviceId;
            ids.push(krbprincipalname[0] as string);
          } else if (
            entryType === "group" ||
            entryType === "hostgroup" ||
            entryType === "netgroup" ||
            entryType === "hbacsvc" ||
            entryType === "hbacsvcgroup" ||
            entryType === "sudocmdgroup"
          ) {
            const groupId = responseData.result.result[i] as cnType;
            const { cn } = groupId;
            ids.push(cn[0] as string);
          } else if (entryType === "sudocmd") {
            const sudoCmd = responseData.result.result[i] as sudoCmdType;
            const { sudocmd } = sudoCmd;
            ids.push(sudocmd[0] as string);
          } else if (entryType === "automember") {
            const automemberId = responseData.result.result[
              i
            ] as automemberType;
            const { cn } = automemberId;
            ids.push(cn[0] as string);
          }
        }

        const result = {
          list: ids,
          count: itemsCount,
          truncated: responseData.result.truncated,
        } as ListResponse;

        return { data: result };
      },
    }),
    getGenericList: build.query<FindRPCResponse, string>({
      query: (objName) => {
        return getCommand({
          method: objName + "_find",
          params: [[], {}],
        });
      },
      providesTags: (_result, _error, objName) => [ipaObjectTag(objName)],
    }),
  }),
});

/**
 * json_metadata is large and changes only with the server version: it is
 * cached for an hour and never refetched just because a component mounts.
 */
export const useGetObjectMetadataQuery = (
  arg?: void,
  options?: Parameters<typeof api.endpoints.getObjectMetadata.useQuery>[1]
) =>
  api.endpoints.getObjectMetadata.useQuery(arg, {
    refetchOnMountOrArgChange: false,
    ...options,
  });

export const {
  useSimpleMutCommandMutation,
  useBatchCommandQuery,
  useBatchMutCommandMutation,
  useGettingGenericQuery,
  useGetGenericListQuery,
  useSearchEntriesMutation,
  useGetIDListMutation,
  useGetEntriesMutation,
} = api;
