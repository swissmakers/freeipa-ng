/**
 * Topology suffixes, segments and graph data (area "topology-replication",
 * legacy topology.js / topology_graph.js).
 *
 * API commands (see API.txt):
 * - topologysuffix_find, topologysuffix_show, topologysuffix_mod,
 *   topologysuffix_verify
 * - topologysegment_find, topologysegment_show, topologysegment_add,
 *   topologysegment_mod, topologysegment_del, topologysegment_reinitialize
 * - server_find (topology nodes and their managed suffixes)
 */
import {
  api,
  Command,
  FindRPCResponse,
  getBatchCommand,
  getCommand,
  ipaObjectTag,
} from "./rpc";
import { getRpcError, toIpaRpcQueryError } from "./rpcErrors";
import { TopologySuffix } from "src/utils/datatypes/globalDataTypes";
import {
  apiToTopologySegment,
  apiToTopologyServer,
  apiToTopologySuffix,
  apiToVerifyResult,
  AttributeRights,
  SegmentReplicationAttr,
  TopologySegmentData,
  TopologyServer,
  TopologyVerifyResult,
} from "src/utils/topologyUtils";

const SUFFIX_TAG = ipaObjectTag("topologysuffix");
const SEGMENT_TAG = ipaObjectTag("topologysegment");
const SERVER_TAG = ipaObjectTag("server");

type ApiEntry = Record<string, unknown>;

interface ShowResult<T> {
  entry: T;
  rights: AttributeRights | undefined;
}

interface BatchItem {
  result?: unknown;
  error?: unknown;
  summary?: string | null;
  value?: unknown;
}

interface BatchData {
  result?: { results?: BatchItem[] };
}

const batchItems = (data: unknown): BatchItem[] =>
  (data as BatchData)?.result?.results ?? [];

const entriesOf = (item: BatchItem | undefined): ApiEntry[] =>
  Array.isArray(item?.result) ? (item?.result as ApiEntry[]) : [];

const rightsOf = (entry: ApiEntry): AttributeRights | undefined =>
  entry.attributelevelrights as AttributeRights | undefined;

/** Data of the topology graph (legacy `TopologyGraphWidget._get_data`). */
interface TopologyGraphData {
  servers: TopologyServer[];
  suffixes: TopologySuffix[];
  segments: TopologySegmentData[];
}

interface TopologySegmentAddPayload {
  suffix: string;
  /** Segment name; empty: the server uses "<left>-to-<right>". */
  cn?: string;
  leftNode: string;
  rightNode: string;
  /** Optional replication attributes ("" = not set). */
  replication?: Partial<Record<SegmentReplicationAttr, string>>;
}

interface TopologySegmentModPayload {
  suffix: string;
  cn: string;
  /** Changed replication attributes ("" removes the value). */
  changes: Partial<Record<SegmentReplicationAttr, string>>;
}

export interface TopologySegmentRef {
  suffix: string;
  cn: string;
}

interface TopologySegmentDeleteResult {
  deleted: TopologySegmentRef[];
  failed: (TopologySegmentRef & { message: string })[];
}

interface TopologySegmentReinitializePayload {
  suffix: string;
  cn: string;
  /** Node that is re-initialized (receives the data of the other node). */
  node: "left" | "right";
  /** Stop a re-initialization that is in progress. */
  stop?: boolean;
}

// The Int option is sent as number, the others as strings
const replicationOptions = (
  values: Partial<Record<SegmentReplicationAttr, string>>,
  skipEmpty: boolean
): Record<string, unknown> => {
  const options: Record<string, unknown> = {};
  Object.entries(values).forEach(([key, value]) => {
    const text = (value ?? "").trim();
    if (text === "") {
      if (!skipEmpty) options[key] = "";
      return;
    }
    options[key] = key === "nsds5replicatimeout" ? Number(text) : text;
  });
  return options;
};

const topologyApi = api.injectEndpoints({
  endpoints: (build) => ({
    /** topologysuffix_find: all suffixes (paginated client side). */
    topologySuffixFind: build.query<TopologySuffix[], string>({
      query: (searchValue) =>
        getCommand({
          method: "topologysuffix_find",
          params: [[searchValue], { sizelimit: 0 }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) =>
        (response.result.result as unknown as ApiEntry[]).map(
          apiToTopologySuffix
        ),
      providesTags: [SUFFIX_TAG],
    }),

    /** topologysuffix_show --all --rights */
    topologySuffixShow: build.query<ShowResult<TopologySuffix>, string>({
      query: (cn) =>
        getCommand({
          method: "topologysuffix_show",
          params: [[cn], { all: true, rights: true }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: { result: { result: ApiEntry } }) => ({
        entry: apiToTopologySuffix(response.result.result),
        rights: rightsOf(response.result.result),
      }),
      providesTags: [SUFFIX_TAG],
    }),

    /** topologysuffix_mod: change the managed LDAP suffix DN. */
    topologySuffixMod: build.mutation<
      TopologySuffix,
      { cn: string; iparepltopoconfroot: string }
    >({
      query: ({ cn, iparepltopoconfroot }) =>
        getCommand({
          method: "topologysuffix_mod",
          params: [[cn], { iparepltopoconfroot }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: { result: { result: ApiEntry } }) =>
        apiToTopologySuffix(response.result.result),
      invalidatesTags: [SUFFIX_TAG],
    }),

    /** topologysuffix_verify of one or more suffixes (one batch). */
    topologySuffixVerify: build.mutation<TopologyVerifyResult[], string[]>({
      query: (suffixes) =>
        getBatchCommand(
          suffixes.map(
            (cn): Command => ({
              method: "topologysuffix_verify",
              params: [[cn], {}],
            })
          )
        ),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: unknown, _meta, suffixes) =>
        suffixes.map((suffix, idx) => {
          const item = batchItems(response)[idx];
          const error = getRpcError(item);
          if (error) {
            return { ...apiToVerifyResult(suffix, {}), error: error.message };
          }
          return apiToVerifyResult(suffix, item?.result as ApiEntry);
        }),
    }),

    /** topologysegment_find in one suffix. */
    topologySegmentFind: build.query<
      TopologySegmentData[],
      { suffix: string; searchValue: string }
    >({
      query: ({ suffix, searchValue }) =>
        getCommand({
          method: "topologysegment_find",
          params: [[suffix, searchValue], { sizelimit: 0 }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse, _meta, { suffix }) =>
        (response.result.result as unknown as ApiEntry[]).map((entry) =>
          apiToTopologySegment(entry, suffix)
        ),
      providesTags: [SEGMENT_TAG],
    }),

    /** topologysegment_show --all --rights */
    topologySegmentShow: build.query<
      ShowResult<TopologySegmentData>,
      TopologySegmentRef
    >({
      query: ({ suffix, cn }) =>
        getCommand({
          method: "topologysegment_show",
          params: [[suffix, cn], { all: true, rights: true }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (
        response: { result: { result: ApiEntry } },
        _meta,
        { suffix }
      ) => ({
        entry: apiToTopologySegment(response.result.result, suffix),
        rights: rightsOf(response.result.result),
      }),
      providesTags: [SEGMENT_TAG],
    }),

    /** topologysegment_add */
    topologySegmentAdd: build.mutation<
      TopologySegmentData,
      TopologySegmentAddPayload
    >({
      query: ({ suffix, cn, leftNode, rightNode, replication }) => {
        const args = cn && cn.trim() !== "" ? [suffix, cn.trim()] : [suffix];
        return getCommand({
          method: "topologysegment_add",
          params: [
            args,
            {
              iparepltoposegmentleftnode: leftNode,
              iparepltoposegmentrightnode: rightNode,
              ...replicationOptions(replication ?? {}, true),
            },
          ],
        });
      },
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (
        response: { result: { result: ApiEntry } },
        _meta,
        { suffix }
      ) => apiToTopologySegment(response.result.result, suffix),
      invalidatesTags: [SEGMENT_TAG],
    }),

    /** topologysegment_mod (replication attributes only, see API.txt) */
    topologySegmentMod: build.mutation<
      TopologySegmentData,
      TopologySegmentModPayload
    >({
      query: ({ suffix, cn, changes }) =>
        getCommand({
          method: "topologysegment_mod",
          params: [[suffix, cn], replicationOptions(changes, false)],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (
        response: { result: { result: ApiEntry } },
        _meta,
        { suffix }
      ) => apiToTopologySegment(response.result.result, suffix),
      invalidatesTags: [SEGMENT_TAG],
    }),

    /** topologysegment_del of several segments (one batch). */
    topologySegmentDelete: build.mutation<
      TopologySegmentDeleteResult,
      TopologySegmentRef[]
    >({
      query: (segments) =>
        getBatchCommand(
          segments.map(
            ({ suffix, cn }): Command => ({
              method: "topologysegment_del",
              params: [[suffix, cn], {}],
            })
          )
        ),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: unknown, _meta, segments) => {
        const result: TopologySegmentDeleteResult = { deleted: [], failed: [] };
        segments.forEach((segment, idx) => {
          const error = getRpcError(batchItems(response)[idx]);
          if (error) {
            result.failed.push({ ...segment, message: error.message });
          } else {
            result.deleted.push(segment);
          }
        });
        return result;
      },
      invalidatesTags: [SEGMENT_TAG],
    }),

    /** topologysegment_reinitialize: returns the server's message. */
    topologySegmentReinitialize: build.mutation<
      string,
      TopologySegmentReinitializePayload
    >({
      query: ({ suffix, cn, node, stop }) =>
        getCommand({
          method: "topologysegment_reinitialize",
          params: [
            [suffix, cn],
            { [node]: true, ...(stop ? { stop: true } : {}) },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: { result: BatchItem }) =>
        String(response.result.summary ?? response.result.value ?? ""),
    }),

    /** server_find: IPA servers with their managed suffixes (selectors). */
    topologyServers: build.query<TopologyServer[], { sizeLimit: number }>({
      query: ({ sizeLimit }) =>
        getCommand({
          method: "server_find",
          params: [[""], { sizelimit: sizeLimit, no_members: false }],
        }),
      extraOptions: { rejectRpcErrors: true },
      transformResponse: (response: FindRPCResponse) =>
        (response.result.result as unknown as ApiEntry[]).map(
          apiToTopologyServer
        ),
      providesTags: [SERVER_TAG],
    }),

    /**
     * Servers, suffixes and the segments of every suffix (legacy graph
     * widget): one batch for servers + suffixes, one for the segments.
     */
    topologyGraphData: build.query<TopologyGraphData, void>({
      async queryFn(_arg, _queryApi, _extraOptions, fetchWithBQ) {
        const first = await fetchWithBQ(
          getBatchCommand([
            {
              method: "server_find",
              params: [[""], { sizelimit: 0, no_members: false }],
            },
            { method: "topologysuffix_find", params: [[""], { sizelimit: 0 }] },
          ])
        );
        if (first.error) return { error: first.error };
        const [serversItem, suffixesItem] = batchItems(first.data);
        const firstError =
          getRpcError(serversItem) ?? getRpcError(suffixesItem);
        if (firstError) return { error: toIpaRpcQueryError(firstError) };

        const servers = entriesOf(serversItem).map(apiToTopologyServer);
        const suffixes = entriesOf(suffixesItem).map(apiToTopologySuffix);
        if (suffixes.length === 0) {
          return { data: { servers, suffixes, segments: [] } };
        }

        const second = await fetchWithBQ(
          getBatchCommand(
            suffixes.map(
              (suffix): Command => ({
                method: "topologysegment_find",
                params: [[suffix.cn], { sizelimit: 0 }],
              })
            )
          )
        );
        if (second.error) return { error: second.error };
        const items = batchItems(second.data);
        const segmentError = items
          .map((item) => getRpcError(item))
          .find((e) => e !== undefined);
        if (segmentError) return { error: toIpaRpcQueryError(segmentError) };

        const segments = suffixes.flatMap((suffix, idx) =>
          entriesOf(items[idx]).map((entry) =>
            apiToTopologySegment(entry, suffix.cn)
          )
        );
        return { data: { servers, suffixes, segments } };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: [SUFFIX_TAG, SEGMENT_TAG, SERVER_TAG],
    }),
  }),
  overrideExisting: false,
});

export const {
  useTopologySuffixFindQuery,
  useTopologySuffixShowQuery,
  useTopologySuffixModMutation,
  useTopologySuffixVerifyMutation,
  useTopologySegmentFindQuery,
  useTopologySegmentShowQuery,
  useTopologySegmentAddMutation,
  useTopologySegmentModMutation,
  useTopologySegmentDeleteMutation,
  useTopologySegmentReinitializeMutation,
  useTopologyServersQuery,
  useTopologyGraphDataQuery,
} = topologyApi;
