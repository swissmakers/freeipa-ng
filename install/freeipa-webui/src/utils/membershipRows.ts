interface MembershipQuery<T> {
  currentData?: T[];
  isFetching: boolean;
  isUninitialized: boolean;
  refetch: () => unknown;
}

export function membershipRows<T>(
  query: MembershipQuery<T>,
  parentLoading: boolean,
  refreshParent: () => void
) {
  return {
    rows: query.currentData ?? [],
    showTableRows: !parentLoading && !query.isFetching,
    refreshTable: () => {
      refreshParent();
      if (!query.isUninitialized) query.refetch();
    },
  };
}
