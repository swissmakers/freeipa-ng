import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { membershipRows } from "src/utils/membershipRows";
import MembershipTable from "./MembershipTable";

describe("membership loading", () => {
  const props = {
    from: "external" as const,
    idKey: "cn",
    columnNamesToShow: ["Member"],
    propertiesToShow: ["cn"],
  };

  it("reserves the empty message for completed empty lists", () => {
    const table = (
      parentLoading: boolean,
      isFetching: boolean,
      currentData?: string[]
    ) => {
      const { rows, showTableRows } = membershipRows(
        {
          currentData,
          isFetching,
          isUninitialized: !currentData && !isFetching,
          refetch: vi.fn(),
        },
        parentLoading,
        vi.fn()
      );
      return (
        <MembershipTable
          {...props}
          entityList={rows}
          showTableRows={showTableRows}
        />
      );
    };
    const { rerender } = render(table(true, false));
    expect(screen.queryByText("No results found")).toBeNull();
    rerender(table(false, true));
    expect(screen.queryByText("No results found")).toBeNull();
    rerender(table(false, false, ["example"]));
    expect(screen.getByText("example")).toBeInTheDocument();
    rerender(table(false, false, []));
    expect(screen.getByText("No results found")).toBeInTheDocument();
  });

  it("refreshes the parent and only re-fetches members when a query has started", () => {
    const refreshParent = vi.fn();
    const refetch = vi.fn();
    const query = { isFetching: false, isUninitialized: true, refetch };
    membershipRows(query, false, refreshParent).refreshTable();
    expect(refetch).not.toHaveBeenCalled();
    membershipRows(
      { ...query, isUninitialized: false },
      false,
      refreshParent
    ).refreshTable();
    expect(refetch).toHaveBeenCalledTimes(1);
    expect(refreshParent).toHaveBeenCalledTimes(2);
  });
});
