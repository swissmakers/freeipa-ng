import React from "react";
import { ReactReduxContext } from "react-redux";

/** Server default of `ipasearchrecordslimit` (ipaConfig). */
export const DEFAULT_SEARCH_SIZE_LIMIT = 100;

/** @public */
export interface SearchSizeLimit {
  /** `sizelimit` for a find command; 0 = unlimited. */
  sizeLimit: number;
  /** Matching `stopIdx` for the generic list helpers (never cuts results). */
  stopIdx: number;
}

/**
 * Size limit for searches that are not paginated (member adders, selectors,
 * dropdown searches): the "Search size limit" of the IPA configuration, like
 * the legacy UI. Results above the limit come back with `truncated: true`
 * and the central baseQuery shows a warning, so nothing is cut silently.
 * Paginated main pages use `sizelimit: 0` (all primary keys) instead.
 */
export const searchSizeLimitOf = (
  config: Record<string, unknown> | undefined
): SearchSizeLimit => {
  const raw = config?.ipasearchrecordslimit;
  const value = Number(Array.isArray(raw) ? raw[0] : raw);
  if (!Number.isFinite(value)) {
    return {
      sizeLimit: DEFAULT_SEARCH_SIZE_LIMIT,
      stopIdx: DEFAULT_SEARCH_SIZE_LIMIT,
    };
  }
  if (value <= 0) {
    // -1/0: unlimited
    return { sizeLimit: 0, stopIdx: Number.MAX_SAFE_INTEGER };
  }
  return { sizeLimit: value, stopIdx: value };
};

const noSubscription = () => () => {};

/**
 * Reads the store if there is one: presentational components using this hook
 * still render in unit tests without a Redux <Provider> (default limit).
 */
const useSearchSizeLimit = (): SearchSizeLimit => {
  const store = React.useContext(ReactReduxContext)?.store;
  const getRaw = () =>
    (
      store?.getState() as
        | { global?: { ipaServerConfiguration?: Record<string, unknown> } }
        | undefined
    )?.global?.ipaServerConfiguration?.ipasearchrecordslimit;
  const raw = React.useSyncExternalStore(
    store ? store.subscribe : noSubscription,
    getRaw,
    getRaw
  );
  return React.useMemo(
    () => searchSizeLimitOf({ ipasearchrecordslimit: raw }),
    [raw]
  );
};

export default useSearchSizeLimit;
