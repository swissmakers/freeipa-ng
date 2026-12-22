import { useMemo } from "react";
import type { BatchRPCResponse } from "src/services/rpc";

export function useBatchRows<T>(response?: BatchRPCResponse) {
  return useMemo(() => {
    const result = response?.result;
    const rows: T[] = [];
    if (result) {
      for (let i = 0; i < result.count; i++) {
        rows.push(result.results[i].result);
      }
    }
    return { rows, totalCount: result?.totalCount ?? 0 };
  }, [response]);
}
