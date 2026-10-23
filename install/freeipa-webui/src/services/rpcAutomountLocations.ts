import {
  api,
  Command,
  getBatchCommand,
  BatchRPCResponse,
  FindRPCResponse,
  getCommand,
  ipaObjectTag,
} from "./rpc";

/**
 * Automount location-related endpoints (search page). Details, maps, keys
 * and the file export are in rpcAutomount.ts.
 *
 * API commands:
 * - automountlocation_find: https://freeipa.readthedocs.io/en/latest/api/automountlocation_find.html
 * - automountlocation_show: https://freeipa.readthedocs.io/en/latest/api/automountlocation_show.html
 * - automountlocation_add: https://freeipa.readthedocs.io/en/latest/api/automountlocation_add.html
 * - automountlocation_del: https://freeipa.readthedocs.io/en/latest/api/automountlocation_del.html
 *
 * The API version is set by the central baseQuery.
 */

const TAG = ipaObjectTag("automountlocation");

interface AutomountLocationsFullDataPayload {
  searchValue: string;
  sizelimit: number;
  startIdx: number;
  stopIdx: number;
}

interface FindLocationArgs {
  cn: string[];
}

interface AutomountLocationAddPayload {
  locationName: string;
}

const extendedApi = api.injectEndpoints({
  endpoints: (build) => ({
    getAutomountLocationsFullData: build.query<
      BatchRPCResponse,
      AutomountLocationsFullDataPayload
    >({
      async queryFn(payloadData, _queryApi, _extraOptions, fetchWithBQ) {
        const { searchValue, sizelimit, startIdx, stopIdx } = payloadData;

        // Step 1: Find location IDs via automountlocation_find
        const findCommand: Command = {
          method: "automountlocation_find",
          params: [[searchValue], { pkey_only: true, sizelimit: sizelimit }],
        };

        const findResult = await fetchWithBQ(getCommand(findCommand));

        if (findResult.error) {
          return { error: findResult.error };
        }

        const findResponse = findResult.data as FindRPCResponse;
        const totalItemsCount = findResponse.result.count as number;
        const pageItemsCount = findResponse.result.result.length as number;

        const locationIds: string[] = [];
        for (let i = startIdx; i < pageItemsCount && i < stopIdx; i++) {
          const loc = findResponse.result.result[i] as FindLocationArgs;
          locationIds.push(loc.cn[0]);
        }

        // Step 2: Show each location via automountlocation_show
        const showCommands: Command[] = locationIds.map((locId) => ({
          method: "automountlocation_show",
          params: [[locId], {}],
        }));

        const showResult = await fetchWithBQ(getBatchCommand(showCommands));

        if (showResult.error) {
          return { error: showResult.error };
        }

        const response = showResult.data as BatchRPCResponse;
        if (response) {
          response.result.totalCount = totalItemsCount;
        }

        return { data: response };
      },
      providesTags: [TAG],
    }),
    addAutomountLocation: build.mutation<
      FindRPCResponse,
      AutomountLocationAddPayload
    >({
      query: (payload) =>
        getCommand({
          method: "automountlocation_add",
          params: [[payload.locationName], {}],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [TAG],
    }),
    deleteAutomountLocations: build.mutation<BatchRPCResponse, string[]>({
      query: (locationNames) => {
        const commands: Command[] = locationNames.map((name) => ({
          method: "automountlocation_del",
          params: [[name], {}],
        }));

        return getBatchCommand(commands);
      },
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: [
        TAG,
        ipaObjectTag("automountmap"),
        ipaObjectTag("automountkey"),
      ],
    }),
  }),
  overrideExisting: false,
});

export const {
  useGetAutomountLocationsFullDataQuery,
  useAddAutomountLocationMutation,
  useDeleteAutomountLocationsMutation,
} = extendedApi;
