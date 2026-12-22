import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { useRecordDraft } from "./useRecordDraft";

type Entry = { uid?: string };
const settled = (currentData: Entry | undefined, fulfilledTimeStamp = 1) => ({
  currentData,
  fulfilledTimeStamp,
  isLoading: false,
  isFetching: false,
});

const renderDraft = (initialProps: ReturnType<typeof settled>) =>
  renderHook((query) => useRecordDraft<Entry>(query, query.currentData ?? {}), {
    initialProps,
  });

describe("useRecordDraft", () => {
  it("shows the current record in the first ready render, including a cache hit", () => {
    const first = settled({ uid: "first" });
    const { result, rerender } = renderDraft(first);
    expect(result.current[0]).toEqual(first.currentData);
    expect(result.current[2]).toBe(false);
    act(() => result.current[1]({ uid: "edit" }));
    rerender({ ...settled(undefined), isFetching: true });
    expect(result.current[2]).toBe(true);
    expect(result.current[0]).toEqual({});
    rerender(settled({ uid: "second" }));
    expect(result.current[0]).toEqual({ uid: "second" });
    expect(result.current[2]).toBe(false);
    rerender(first);
    expect(result.current[0]).toEqual(first.currentData);
  });

  it("keeps a draft during refresh and resets it when the same data is fulfilled again", () => {
    const query = settled({ uid: "first" });
    const { result, rerender } = renderDraft(query);
    act(() => result.current[1]({ uid: "edit" }));
    rerender({ ...query, isFetching: true });
    expect(result.current[2]).toBe(false);
    expect(result.current[0]).toEqual({ uid: "edit" });
    rerender({ ...query, fulfilledTimeStamp: 2 });
    expect(result.current[0]).toEqual(query.currentData);
  });

  it("reports an empty result only after loading or retrying has finished", () => {
    const { result, rerender } = renderDraft({
      ...settled(undefined),
      isLoading: true,
      isFetching: true,
    });
    expect(result.current[2]).toBe(true);
    rerender({ ...settled({}), isFetching: true });
    expect(result.current[2]).toBe(true);
    rerender(settled({}));
    expect(result.current[2]).toBe(false);
    rerender(settled(undefined));
    expect(result.current[2]).toBe(false);
  });
});
