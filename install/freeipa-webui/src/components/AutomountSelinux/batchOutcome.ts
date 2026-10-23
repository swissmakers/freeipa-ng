/**
 * Outcome of a batch of one command per object (delete, enable, ...).
 */
import { getRpcError, IpaRpcError } from "src/services/rpcErrors";

interface BatchOutcome {
  succeeded: string[];
  failed: { name: string; error: IpaRpcError }[];
}

/** Split the objects of a batch response into succeeded and failed ones. */
export const batchOutcome = (names: string[], data: unknown): BatchOutcome => {
  const results =
    (data as { result?: { results?: unknown[] } } | undefined)?.result
      ?.results ?? [];
  const outcome: BatchOutcome = { succeeded: [], failed: [] };
  names.forEach((name, index) => {
    const error = getRpcError(results[index]);
    if (error) {
      outcome.failed.push({ name, error });
    } else {
      outcome.succeeded.push(name);
    }
  });
  return outcome;
};

/** "name: message" lines of the failed objects. */
export const failureText = (outcome: BatchOutcome): string =>
  outcome.failed.map((f) => `${f.name}: ${f.error.message}`).join("; ");
