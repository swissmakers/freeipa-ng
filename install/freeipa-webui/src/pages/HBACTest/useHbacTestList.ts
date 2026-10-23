/**
 * Data of a paginated HBAC test list (legacy test_facet.refresh): all
 * primary keys of the search (`<object>_find --pkey-only --sizelimit=0`),
 * then the entries of the shown page (`<object>_show` batch).
 */
import {
  useHbactestFindKeysQuery,
  useHbactestShowEntriesQuery,
} from "src/services/rpcHbacTest";
import {
  HbacTestObject,
  IpaEntry,
  lastPageOf,
  pageOf,
} from "src/utils/hbacTestUtils";
import type { HbacTestListView } from "./hbacTestState";

const NO_KEYS: string[] = [];
const NO_ENTRIES: Record<string, IpaEntry> = {};
const NO_ERRORS: Record<string, string> = {};

interface HbacTestList {
  /** All primary keys matching the search. */
  keys: string[];
  /** Current page, clamped to the existing pages. */
  page: number;
  /** Primary keys of the current page. */
  pageKeys: string[];
  entries: Record<string, IpaEntry>;
  /** Errors of single entries (e.g. deleted meanwhile). */
  entryErrors: Record<string, string>;
  /** The search has not finished yet (keys are not known). */
  isSearching: boolean;
  /** The entries of the shown page are read. */
  isLoadingEntries: boolean;
  error: unknown;
  refetch: () => void;
}

export const useHbacTestList = (
  object: HbacTestObject,
  view: HbacTestListView
): HbacTestList => {
  const keysQuery = useHbactestFindKeysQuery({ object, filter: view.filter });
  const keys = keysQuery.currentData?.keys ?? NO_KEYS;
  const page = Math.min(view.page, lastPageOf(keys.length, view.perPage));
  const pageKeys = pageOf(keys, page, view.perPage);
  const entriesQuery = useHbactestShowEntriesQuery(
    { object, keys: pageKeys },
    { skip: pageKeys.length === 0 }
  );

  return {
    keys,
    page,
    pageKeys,
    entries: entriesQuery.currentData?.entries ?? NO_ENTRIES,
    entryErrors: entriesQuery.currentData?.errors ?? NO_ERRORS,
    isSearching: keysQuery.isFetching,
    isLoadingEntries: entriesQuery.isFetching,
    error: keysQuery.error ?? entriesQuery.error,
    refetch: () => {
      keysQuery.refetch();
      if (pageKeys.length > 0) entriesQuery.refetch();
    },
  };
};
