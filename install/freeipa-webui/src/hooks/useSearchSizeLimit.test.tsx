import React from "react";
import { describe, expect, it } from "vitest";
import { renderHook } from "@testing-library/react";
import { Provider } from "react-redux";
import useSearchSizeLimit, {
  DEFAULT_SEARCH_SIZE_LIMIT,
  searchSizeLimitOf,
} from "./useSearchSizeLimit";
import { setupStore } from "src/store/store";
import { userMetadataLoaded } from "src/store/Global/global-slice";
import { adminMetadata } from "src/test/render";

describe("searchSizeLimitOf", () => {
  it("uses the configured search records limit", () => {
    expect(searchSizeLimitOf({ ipasearchrecordslimit: ["250"] })).toEqual({
      sizeLimit: 250,
      stopIdx: 250,
    });
  });

  it("treats -1 and 0 as unlimited", () => {
    expect(searchSizeLimitOf({ ipasearchrecordslimit: ["-1"] })).toEqual({
      sizeLimit: 0,
      stopIdx: Number.MAX_SAFE_INTEGER,
    });
    expect(searchSizeLimitOf({ ipasearchrecordslimit: 0 }).sizeLimit).toBe(0);
  });

  it("falls back to the IPA default", () => {
    expect(searchSizeLimitOf(undefined).sizeLimit).toBe(
      DEFAULT_SEARCH_SIZE_LIMIT
    );
  });
});

describe("useSearchSizeLimit", () => {
  it("reads the configuration from the store", () => {
    const store = setupStore();
    store.dispatch(
      userMetadataLoaded(
        adminMetadata({
          ipaServerConfiguration: { ipasearchrecordslimit: ["42"] },
        })
      )
    );
    const { result } = renderHook(() => useSearchSizeLimit(), {
      wrapper: ({ children }) => <Provider store={store}>{children}</Provider>,
    });
    expect(result.current).toEqual({ sizeLimit: 42, stopIdx: 42 });
  });

  it("works without a store (presentational component tests)", () => {
    const { result } = renderHook(() => useSearchSizeLimit());
    expect(result.current.sizeLimit).toBe(DEFAULT_SEARCH_SIZE_LIMIT);
  });
});
