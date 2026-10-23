/**
 * Endpoints of the HBAC test wizard (legacy hbactest.js).
 *
 * - hbactestFindKeys:    <object>_find --pkey-only --sizelimit=0
 *                        (all primary keys of a step's list, like the
 *                        legacy paginated search facets)
 * - hbactestShowEntries: batch of <object>_show for the shown page
 * - hbactestRun:         hbactest(user, targethost, service; rules*,
 *                        enabled?, disabled?, sizelimit?)
 */
import { api, Command, getBatchCommand, getCommand, ipaObjectTag } from "./rpc";
import {
  HBAC_TEST_PKEY,
  HbacTestObject,
  HbacTestRequest,
  HbacTestResult,
  hbacTestOptions,
  IpaEntry,
  parseHbacTestResult,
} from "src/utils/hbacTestUtils";

interface HbacTestFindKeysArgs {
  object: HbacTestObject;
  /** Search criteria (legacy search filter). */
  filter: string;
}

interface HbacTestKeys {
  keys: string[];
  truncated: boolean;
}

interface HbacTestShowEntriesArgs {
  object: HbacTestObject;
  keys: string[];
  /** Include the member attributes (rule details of the result table). */
  withMembers?: boolean;
}

interface HbacTestEntries {
  /** Entries by primary key. */
  entries: Record<string, IpaEntry>;
  /** Error message by primary key (e.g. deleted meanwhile). */
  errors: Record<string, string>;
}

interface FindResponse {
  result: { result: IpaEntry[]; truncated?: boolean };
}

interface BatchItem {
  result?: IpaEntry;
  error?: string | { message?: string } | null;
}

interface BatchResponse {
  result: { results: BatchItem[] };
}

const errorText = (error: BatchItem["error"]) =>
  typeof error === "string" ? error : (error?.message ?? "");

const hbacTestApi = api.injectEndpoints({
  endpoints: (build) => ({
    hbactestFindKeys: build.query<HbacTestKeys, HbacTestFindKeysArgs>({
      query: ({ object, filter }) =>
        getCommand({
          method: `${object}_find`,
          params: [[filter], { pkey_only: true, sizelimit: 0 }],
        }),
      transformResponse: (response: FindResponse, _meta, { object }) => {
        const pkey = HBAC_TEST_PKEY[object];
        const keys = (response?.result?.result ?? [])
          .map((entry) => {
            const value = entry[pkey];
            return String(Array.isArray(value) ? value[0] : (value ?? ""));
          })
          .filter((key) => key !== "");
        return { keys, truncated: response?.result?.truncated === true };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: (_result, _error, { object }) => [ipaObjectTag(object)],
    }),
    hbactestShowEntries: build.query<HbacTestEntries, HbacTestShowEntriesArgs>({
      query: ({ object, keys, withMembers }) =>
        getBatchCommand(
          keys.map(
            (key): Command => ({
              method: `${object}_show`,
              params: [[key], withMembers ? {} : { no_members: true }],
            })
          )
        ),
      transformResponse: (response: BatchResponse, _meta, { keys }) => {
        const entries: Record<string, IpaEntry> = {};
        const errors: Record<string, string> = {};
        const items = response?.result?.results ?? [];
        keys.forEach((key, index) => {
          const item = items[index];
          if (item?.error) {
            errors[key] = errorText(item.error);
          } else if (item?.result) {
            entries[key] = item.result;
          }
        });
        return { entries, errors };
      },
      extraOptions: { rejectRpcErrors: true },
      providesTags: (_result, _error, { object }) => [ipaObjectTag(object)],
    }),
    hbactestRun: build.mutation<HbacTestResult, HbacTestRequest>({
      query: (request) =>
        getCommand({
          method: "hbactest",
          params: [[], hbacTestOptions(request)],
        }),
      transformResponse: (response: { result: unknown }) =>
        parseHbacTestResult(response?.result),
      extraOptions: { rejectRpcErrors: true },
    }),
  }),
  overrideExisting: false,
});

export const {
  useHbactestFindKeysQuery,
  useHbactestShowEntriesQuery,
  useHbactestRunMutation,
} = hbacTestApi;
