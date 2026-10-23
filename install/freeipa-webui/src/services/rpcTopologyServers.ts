/**
 * Endpoints of the "topology-servers" area: IPA servers, server roles,
 * IPA locations and the domain level (legacy topology.js).
 *
 * API commands (API.txt):
 * - server_find, server_show, server_mod, server_del, server_state,
 *   server_conncheck
 * - server_role_find
 * - config_show (CA renewal master, DNSSec key master, hidden servers)
 * - location_find, location_show, location_add, location_mod, location_del
 * - domainlevel_get, domainlevel_set
 */
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import {
  AggregatedRole,
  aggregateRoles,
  apiToLocation,
  apiToLocationServers,
  apiToServerAttributes,
  apiToServerRoleEntry,
  apiToTopologyServer,
  IpaLocation,
  LocationServer,
  messagesOf,
  RpcMessage,
  ServerAttributes,
  ServerRoleEntry,
  TopologyServer,
} from "src/utils/topologyServersUtils";
import { getRpcError, IpaRpcError } from "./rpcErrors";

/** JSON-RPC envelope as returned by the baseQuery. */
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
  messages?: unknown[];
}

interface BatchResult {
  results: Record<string, unknown>[];
}

/** Outcome of a batch: names that succeeded, errors and messages. */
interface BatchOutcome {
  succeeded: string[];
  errors: { name: string; error: IpaRpcError }[];
  messages: RpcMessage[];
}

const toBatchOutcome = (
  names: string[],
  response: RpcEnvelope<BatchResult>
): BatchOutcome => {
  const outcome: BatchOutcome = { succeeded: [], errors: [], messages: [] };
  const results = response.result?.results ?? [];
  names.forEach((name, idx) => {
    const item = results[idx];
    const error = getRpcError(item);
    if (error) {
      outcome.errors.push({ name, error });
    } else {
      outcome.succeeded.push(name);
      outcome.messages.push(...messagesOf(item));
    }
  });
  return outcome;
};

interface ServerFindArgs {
  /** Search criteria (server name). */
  criteria?: string;
  /** Only servers that are not in this location (location adder). */
  notInLocation?: string;
  /** `sizelimit`; 0 = all (paginated lists). */
  sizeLimit?: number;
  /** Also return the enabled roles of each server (`no_members: false`). */
  withRoles?: boolean;
}

interface ServerFindResult {
  servers: TopologyServer[];
  truncated: boolean;
}

interface ServerModArgs {
  cn: string;
  /** New location; "" removes the server from its location. */
  location?: string;
  /** New service weight; "" resets it to the default. */
  weight?: string;
}

interface ServerModResult {
  server: TopologyServer;
  messages: RpcMessage[];
}

interface ServerDeleteArgs {
  cn: string;
  ignoreTopologyDisconnect?: boolean;
  ignoreLastOfRole?: boolean;
  force?: boolean;
}

export interface ConncheckResult {
  ok: boolean;
  lines: string[];
}

interface ServerRoleFindArgs {
  role?: string;
  server?: string;
  includeMaster?: boolean;
}

interface LocationFindResult {
  locations: IpaLocation[];
  truncated: boolean;
}

interface LocationDetails {
  location: IpaLocation;
  servers: LocationServer[];
  messages: RpcMessage[];
}

const SERVER = ipaObjectTag("server");
const SERVER_ROLE = ipaObjectTag("server_role");
const LOCATION = ipaObjectTag("location");
const CONFIG = ipaObjectTag("config");
const DOMAIN_LEVEL = ipaObjectTag("domainlevel");
// Changes of servers also change the replication topology (graph, segments)
const TOPOLOGY_SEGMENT = ipaObjectTag("topologysegment");

const topologyServersApi = api.injectEndpoints({
  endpoints: (build) => ({
    // ---- IPA servers -------------------------------------------------
    topologyServerFind: build.query<ServerFindResult, ServerFindArgs>({
      query: (args) => {
        const options: Record<string, unknown> = {
          sizelimit: args.sizeLimit ?? 0,
        };
        if (args.withRoles) options.no_members = false;
        if (args.notInLocation) options.not_in_location = [args.notInLocation];
        return getCommand({
          method: "server_find",
          params: [[args.criteria ?? ""], options],
        });
      },
      transformResponse: (response: RpcEnvelope<FindResult>) => ({
        servers: (response.result?.result ?? []).map(apiToTopologyServer),
        truncated: response.result?.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [SERVER],
    }),
    topologyServerShow: build.query<TopologyServer, string>({
      query: (cn) => getCommand({ method: "server_show", params: [[cn], {}] }),
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        apiToTopologyServer(response.result?.result ?? {}),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [SERVER],
    }),
    topologyServerMod: build.mutation<ServerModResult, ServerModArgs>({
      query: ({ cn, location, weight }) => {
        const options: Record<string, unknown> = {};
        if (location !== undefined) options.ipalocation_location = location;
        if (weight !== undefined) {
          options.ipaserviceweight = weight === "" ? "" : Number(weight);
        }
        return getCommand({ method: "server_mod", params: [[cn], options] });
      },
      transformResponse: (response: RpcEnvelope<EntryResult>) => ({
        server: apiToTopologyServer(response.result?.result ?? {}),
        messages: messagesOf(response.result),
      }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [SERVER, LOCATION],
    }),
    /** Remove servers from their location (location details). */
    topologyServersClearLocation: build.mutation<BatchOutcome, string[]>({
      query: (cns) =>
        getBatchCommand(
          cns.map(
            (cn): Command => ({
              method: "server_mod",
              params: [[cn], { ipalocation_location: "" }],
            })
          )
        ),
      transformResponse: (response: RpcEnvelope<BatchResult>, _meta, cns) =>
        toBatchOutcome(cns, response),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [SERVER, LOCATION],
    }),
    topologyServerDelete: build.mutation<RpcMessage[], ServerDeleteArgs>({
      query: (args) => {
        const options: Record<string, unknown> = {};
        if (args.ignoreTopologyDisconnect) {
          options.ignore_topology_disconnect = true;
        }
        if (args.ignoreLastOfRole) options.ignore_last_of_role = true;
        if (args.force) options.force = true;
        return getCommand({
          method: "server_del",
          params: [[args.cn], options],
        });
      },
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        messagesOf(response.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [
        SERVER,
        SERVER_ROLE,
        LOCATION,
        CONFIG,
        TOPOLOGY_SEGMENT,
      ],
    }),
    topologyServerState: build.mutation<
      RpcMessage[],
      { cn: string; state: "enabled" | "hidden" }
    >({
      query: ({ cn, state }) =>
        getCommand({ method: "server_state", params: [[cn], { state }] }),
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        messagesOf(response.result),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [SERVER, SERVER_ROLE, CONFIG],
    }),
    /**
     * Connection check from the server answering the request (`cn` must be
     * its host name, env.host) to `remoteCn`.
     */
    topologyServerConncheck: build.mutation<
      ConncheckResult,
      { cn: string; remoteCn: string }
    >({
      query: ({ cn, remoteCn }) =>
        getCommand({
          method: "server_conncheck",
          params: [[cn, remoteCn], {}],
        }),
      transformResponse: (
        response: RpcEnvelope<{ result: boolean; messages?: unknown[] }>
      ) => ({
        ok: response.result?.result === true,
        lines: messagesOf(response.result).map((m) => m.message),
      }),
      extraOptions: { rejectRpcErrors: true },
    }),
    // ---- Server roles ------------------------------------------------
    serverRoleFind: build.query<ServerRoleEntry[], ServerRoleFindArgs>({
      query: (args) => {
        const options: Record<string, unknown> = {};
        if (args.role) options.role_servrole = args.role;
        if (args.server) options.server_server = args.server;
        if (args.includeMaster) options.include_master = true;
        return getCommand({
          method: "server_role_find",
          params: [[], options],
        });
      },
      transformResponse: (response: RpcEnvelope<FindResult>) =>
        (response.result?.result ?? []).map(apiToServerRoleEntry),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [SERVER_ROLE, SERVER],
    }),
    /** All roles with their best status (legacy server role search). */
    serverRoleList: build.query<AggregatedRole[], void>({
      query: () => getCommand({ method: "server_role_find", params: [[], {}] }),
      transformResponse: (response: RpcEnvelope<FindResult>) =>
        aggregateRoles(
          (response.result?.result ?? []).map(apiToServerRoleEntry)
        ),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [SERVER_ROLE, SERVER],
    }),
    topologyServerAttributes: build.query<ServerAttributes, void>({
      query: () => getCommand({ method: "config_show", params: [[], {}] }),
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        apiToServerAttributes(response.result?.result ?? {}),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [CONFIG, SERVER_ROLE],
    }),
    // ---- Domain level ------------------------------------------------
    domainLevelGet: build.query<number, void>({
      query: () => getCommand({ method: "domainlevel_get", params: [[], {}] }),
      transformResponse: (response: RpcEnvelope<{ result: number }>) =>
        Number(response.result?.result ?? 0),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [DOMAIN_LEVEL],
    }),
    domainLevelSet: build.mutation<number, number>({
      query: (level) =>
        getCommand({ method: "domainlevel_set", params: [[level], {}] }),
      transformResponse: (response: RpcEnvelope<{ result: number }>) =>
        Number(response.result?.result ?? 0),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [DOMAIN_LEVEL],
    }),
    // ---- IPA locations -----------------------------------------------
    locationFind: build.query<
      LocationFindResult,
      { criteria?: string; sizeLimit?: number }
    >({
      query: ({ criteria, sizeLimit }) =>
        getCommand({
          method: "location_find",
          params: [[criteria ?? ""], { sizelimit: sizeLimit ?? 0 }],
        }),
      transformResponse: (response: RpcEnvelope<FindResult>) => ({
        locations: (response.result?.result ?? []).map(apiToLocation),
        truncated: response.result?.truncated ?? false,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [LOCATION],
    }),
    locationShow: build.query<LocationDetails, string>({
      query: (idnsname) =>
        getCommand({ method: "location_show", params: [[idnsname], {}] }),
      transformResponse: (
        response: RpcEnvelope<
          EntryResult & {
            servers?: Record<string, Record<string, unknown>>;
          }
        >
      ) => {
        const location = apiToLocation(response.result?.result ?? {});
        return {
          location,
          servers: apiToLocationServers(
            response.result?.servers,
            location.servers_server
          ),
          messages: messagesOf(response.result),
        };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: [LOCATION, SERVER],
    }),
    locationAdd: build.mutation<
      IpaLocation,
      { idnsname: string; description?: string }
    >({
      query: ({ idnsname, description }) =>
        getCommand({
          method: "location_add",
          params: [[idnsname], description ? { description } : {}],
        }),
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        apiToLocation(response.result?.result ?? {}),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [LOCATION],
    }),
    locationMod: build.mutation<
      IpaLocation,
      { idnsname: string; description: string }
    >({
      query: ({ idnsname, description }) =>
        getCommand({
          method: "location_mod",
          params: [[idnsname], { description }],
        }),
      transformResponse: (response: RpcEnvelope<EntryResult>) =>
        apiToLocation(response.result?.result ?? {}),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [LOCATION],
    }),
    locationDelete: build.mutation<BatchOutcome, string[]>({
      query: (names) =>
        getBatchCommand(
          names.map(
            (name): Command => ({
              method: "location_del",
              params: [[name], {}],
            })
          )
        ),
      transformResponse: (response: RpcEnvelope<BatchResult>, _meta, names) =>
        toBatchOutcome(names, response),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [LOCATION, SERVER],
    }),
  }),
  overrideExisting: false,
});

export const {
  useTopologyServerFindQuery,
  useTopologyServerShowQuery,
  useTopologyServerModMutation,
  useTopologyServersClearLocationMutation,
  useTopologyServerDeleteMutation,
  useTopologyServerStateMutation,
  useTopologyServerConncheckMutation,
  useServerRoleFindQuery,
  useServerRoleListQuery,
  useTopologyServerAttributesQuery,
  useDomainLevelGetQuery,
  useDomainLevelSetMutation,
  useLocationFindQuery,
  useLocationShowQuery,
  useLocationAddMutation,
  useLocationModMutation,
  useLocationDeleteMutation,
} = topologyServersApi;
