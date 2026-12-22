import { useCallback, useState } from "react";

interface RecordQuery {
  currentData?: unknown;
  fulfilledTimeStamp?: number;
  isLoading: boolean;
  isFetching: boolean;
}

// RTK Query can keep the previous argument's data while the next one loads.
export function useRecordDraft<T extends object>(
  query: RecordQuery,
  initial: T
) {
  const { currentData, fulfilledTimeStamp } = query;
  const [edit, setEdit] = useState<{
    source: unknown;
    stamp?: number;
    value: T;
  }>();
  const current =
    edit && edit.source === currentData && edit.stamp === fulfilledTimeStamp;
  if (edit && !current) setEdit(undefined);

  const value = current ? edit.value : initial;
  const setValue = useCallback(
    (value: T) =>
      setEdit({ source: currentData, stamp: fulfilledTimeStamp, value }),
    [currentData, fulfilledTimeStamp]
  );
  const loading =
    query.isLoading ||
    (query.isFetching &&
      (currentData === undefined || !Object.keys(initial).length));

  return [value, setValue, loading] as const;
}
