import {
  api,
  BatchRPCResponse,
  Command,
  FindRPCResponse,
  getBatchCommand,
  getCommand,
  ipaObjectTag,
} from "./rpc";
import {
  apiToAutomountKey,
  apiToAutomountLocationDetails,
  apiToAutomountMap,
  AutomountKey,
  AutomountLocationDetails,
  AutomountMap,
  AutomountMapType,
} from "src/utils/automountUtils";

/**
 * Automount location details, maps and keys (legacy automount.js) and the
 * `automountlocation_tofiles` export.
 *
 * API commands (see API.txt):
 * - automountlocation_show(cn), automountlocation_tofiles(cn)
 * - automountmap_find/show/add/mod/del(automountlocationcn, automountmapname)
 * - automountmap_add_indirect(automountlocationcn, automountmapname; key, parentmap?)
 * - automountkey_find/show/add/mod/del(automountlocationcn,
 *   automountmapautomountmapname; automountkey, automountinformation)
 *
 * The API version is set by the central baseQuery.
 */

const LOCATION_TAG = ipaObjectTag("automountlocation");
const MAP_TAG = ipaObjectTag("automountmap");
const KEY_TAG = ipaObjectTag("automountkey");

interface AutomountMapRef {
  location: string;
  map: string;
}

interface AutomountMapFindPayload {
  location: string;
  criteria: string;
}

interface AutomountMapAddPayload extends AutomountMapRef {
  type: AutomountMapType;
  description: string;
  /** Indirect maps: mount point (key in the parent map). */
  key?: string;
  /** Indirect maps: parent map (server default auto.master). */
  parentmap?: string;
}

interface AutomountMapModPayload extends AutomountMapRef {
  description: string;
}

interface AutomountMapDeletePayload {
  location: string;
  maps: string[];
}

interface AutomountKeyFindPayload extends AutomountMapRef {
  criteria: string;
}

interface AutomountKeyRef extends AutomountMapRef {
  key: string;
  info: string;
}

interface AutomountKeyModPayload extends AutomountKeyRef {
  newInfo: string;
}

interface AutomountKeyDeletePayload extends AutomountMapRef {
  keys: { key: string; info: string }[];
}

interface AutomountListResult<T> {
  entries: T[];
  truncated: boolean;
}

const findEntries = (response: FindRPCResponse) =>
  (response.result.result ?? []) as unknown as Record<string, unknown>[];

const automountApi = api.injectEndpoints({
  endpoints: (build) => ({
    automountLocationShow: build.query<AutomountLocationDetails, string>({
      query: (location) =>
        getCommand({
          method: "automountlocation_show",
          params: [[location], { all: true, rights: true }],
        }),
      transformResponse: (response: FindRPCResponse) =>
        apiToAutomountLocationDetails(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [LOCATION_TAG],
    }),

    /** `ipa automountlocation-tofiles`: auto.master, its maps, orphan maps. */
    automountLocationToFiles: build.query<Record<string, unknown>, string>({
      query: (location) =>
        getCommand({
          method: "automountlocation_tofiles",
          params: [[location], {}],
        }),
      transformResponse: (response: FindRPCResponse) =>
        (response.result.result ?? {}) as Record<string, unknown>,
      extraOptions: { rejectRpcErrors: true },
      providesTags: [MAP_TAG, KEY_TAG],
    }),

    /** All maps of a location (nested search; paginated client side). */
    automountMapFind: build.query<
      AutomountListResult<AutomountMap>,
      AutomountMapFindPayload
    >({
      query: ({ location, criteria }) =>
        getCommand({
          method: "automountmap_find",
          params: [[location, criteria], { sizelimit: 0 }],
        }),
      transformResponse: (response: FindRPCResponse) => ({
        entries: findEntries(response).map(apiToAutomountMap),
        truncated: !!response.result.truncated,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [MAP_TAG],
    }),

    automountMapShow: build.query<AutomountMap, AutomountMapRef>({
      query: ({ location, map }) =>
        getCommand({
          method: "automountmap_show",
          params: [[location, map], { all: true, rights: true }],
        }),
      transformResponse: (response: FindRPCResponse) =>
        apiToAutomountMap(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [MAP_TAG],
    }),

    /** Direct (`automountmap_add`) or indirect (`automountmap_add_indirect`) map. */
    automountMapAdd: build.mutation<FindRPCResponse, AutomountMapAddPayload>({
      query: ({ location, map, type, description, key, parentmap }) => {
        const options: Record<string, unknown> = {};
        if (description !== "") options.description = description;
        if (type === "indirect") {
          options.key = key;
          if (parentmap) options.parentmap = parentmap;
        }
        return getCommand({
          method:
            type === "indirect"
              ? "automountmap_add_indirect"
              : "automountmap_add",
          params: [[location, map], options],
        });
      },
      extraOptions: { rejectRpcErrors: true },
      // an indirect map also adds a key to its parent map
      invalidatesTags: [MAP_TAG, KEY_TAG],
    }),

    automountMapMod: build.mutation<FindRPCResponse, AutomountMapModPayload>({
      query: ({ location, map, description }) =>
        getCommand({
          method: "automountmap_mod",
          params: [[location, map], { description, all: true, rights: true }],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [MAP_TAG],
    }),

    /** One `automountmap_del` per map, so every failure is reported. */
    automountMapDelete: build.mutation<
      BatchRPCResponse,
      AutomountMapDeletePayload
    >({
      query: ({ location, maps }) =>
        getBatchCommand(
          maps.map(
            (map): Command => ({
              method: "automountmap_del",
              params: [[location, [map]], {}],
            })
          )
        ),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [MAP_TAG, KEY_TAG],
    }),

    /** All keys of a map with their mount information. */
    automountKeyFind: build.query<
      AutomountListResult<AutomountKey>,
      AutomountKeyFindPayload
    >({
      query: ({ location, map, criteria }) =>
        getCommand({
          method: "automountkey_find",
          params: [[location, map, criteria], { sizelimit: 0 }],
        }),
      transformResponse: (response: FindRPCResponse) => ({
        entries: findEntries(response).map(apiToAutomountKey),
        truncated: !!response.result.truncated,
      }),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [KEY_TAG],
    }),

    automountKeyShow: build.query<AutomountKey, AutomountKeyRef>({
      query: ({ location, map, key, info }) => {
        const options: Record<string, unknown> = {
          automountkey: key,
          all: true,
          rights: true,
        };
        if (info !== "") options.automountinformation = info;
        return getCommand({
          method: "automountkey_show",
          params: [[location, map], options],
        });
      },
      transformResponse: (response: FindRPCResponse) =>
        apiToAutomountKey(response.result.result),
      extraOptions: { rejectRpcErrors: true },
      providesTags: [KEY_TAG],
    }),

    automountKeyAdd: build.mutation<FindRPCResponse, AutomountKeyRef>({
      query: ({ location, map, key, info }) =>
        getCommand({
          method: "automountkey_add",
          params: [
            [location, map],
            { automountkey: key, automountinformation: info },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [KEY_TAG],
    }),

    /** Change the mount information (legacy key details: key is read-only). */
    automountKeyMod: build.mutation<FindRPCResponse, AutomountKeyModPayload>({
      query: ({ location, map, key, info, newInfo }) =>
        getCommand({
          method: "automountkey_mod",
          params: [
            [location, map],
            {
              automountkey: key,
              automountinformation: info,
              newautomountinformation: newInfo,
            },
          ],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [KEY_TAG],
    }),

    /** One `automountkey_del` per key (key + mount information). */
    automountKeyDelete: build.mutation<
      BatchRPCResponse,
      AutomountKeyDeletePayload
    >({
      query: ({ location, map, keys }) =>
        getBatchCommand(
          keys.map(
            ({ key, info }): Command => ({
              method: "automountkey_del",
              params: [
                [location, map],
                { automountkey: key, automountinformation: info },
              ],
            })
          )
        ),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [KEY_TAG],
    }),
  }),
  overrideExisting: false,
});

export const {
  useAutomountLocationShowQuery,
  useAutomountLocationToFilesQuery,
  useAutomountMapFindQuery,
  useAutomountMapShowQuery,
  useAutomountMapAddMutation,
  useAutomountMapModMutation,
  useAutomountMapDeleteMutation,
  useAutomountKeyFindQuery,
  useAutomountKeyShowQuery,
  useAutomountKeyAddMutation,
  useAutomountKeyModMutation,
  useAutomountKeyDeleteMutation,
} = automountApi;
