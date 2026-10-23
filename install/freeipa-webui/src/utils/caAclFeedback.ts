/**
 * Alerts for the results of CA ACL operations (batch errors, failed
 * members). Messages of the server are shown as they come (the server
 * translates them according to the UI language).
 */
import { addAlert } from "src/store/Global/alerts-slice";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
import { i18n } from "src/i18n";
import { MemberFailure, memberFailures } from "./caAclUtils";

type Dispatch = (action: ReturnType<typeof addAlert>) => unknown;

/** Number of sub-commands of a batch response that succeeded. */
export const batchSuccessCount = (response: unknown): number => {
  const results = (response as { result?: { results?: unknown[] } })?.result
    ?.results;
  if (!Array.isArray(results)) return 0;
  return results.filter(
    (item) =>
      item !== null &&
      typeof item === "object" &&
      !(item as { error?: unknown }).error
  ).length;
};

/** Show one danger alert per failed sub-command; returns the count. */
export const alertBatchErrors = (
  dispatch: Dispatch,
  response: unknown,
  name: string
): number => {
  const errors = getBatchRpcErrors(response);
  errors.forEach((error, idx) =>
    dispatch(
      addAlert({
        name: `${name}-${idx}`,
        title: describeError(error),
        variant: "danger",
      })
    )
  );
  return errors.length;
};

/** Show an RTK Query error (transport or rejected JSON-RPC error). */
export const alertError = (dispatch: Dispatch, error: unknown, name: string) =>
  dispatch(
    addAlert({
      name,
      title: describeError(error as Parameters<typeof describeError>[0]),
      variant: "danger",
    })
  );

/** Members that the server did not add/remove, from all batch results. */
export const batchMemberFailures = (response: unknown): MemberFailure[] => {
  const results = (response as { result?: { results?: unknown[] } })?.result
    ?.results;
  if (!Array.isArray(results)) return [];
  return results.flatMap((item) => memberFailures(item));
};

export const formatMemberFailures = (failures: MemberFailure[]): string =>
  failures
    .map((f) =>
      f.reason
        ? i18n.t("caacl:members.failedEntry", {
            name: f.name,
            reason: f.reason,
          })
        : f.name
    )
    .join(", ");

/** Sum of `completed` of caacl_add_* / caacl_remove_* batch results. */
export const batchCompletedCount = (response: unknown): number => {
  const results = (response as { result?: { results?: unknown[] } })?.result
    ?.results;
  if (!Array.isArray(results)) return 0;
  return results.reduce<number>((sum, item) => {
    const completed = (item as { completed?: unknown } | null)?.completed;
    return sum + (typeof completed === "number" ? completed : 0);
  }, 0);
};
