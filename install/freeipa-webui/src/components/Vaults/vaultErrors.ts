/**
 * Messages of vault errors: translated crypto errors (vaults:crypto.<code>)
 * and IPA/HTTP errors (describeError).
 */
import { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import { SerializedError } from "@reduxjs/toolkit";
import { i18n, QualifiedKey } from "src/i18n";
import { describeError, getRpcError } from "src/services/rpcErrors";
import { isVaultCryptoError } from "src/utils/vaultCrypto";

/** InvocationError "KRA service is not enabled" of every vault command. */
export const isKraDisabledError = (error: unknown): boolean => {
  const rpcError = getRpcError(error);
  return (
    rpcError !== undefined &&
    rpcError.code === 3000 &&
    /KRA/.test(rpcError.message)
  );
};

export const describeVaultError = (error: unknown): string => {
  if (isVaultCryptoError(error)) {
    return i18n.t(`vaults:crypto.${error.code}` as QualifiedKey);
  }
  if (isKraDisabledError(error)) {
    return i18n.t("vaults:errors.kraDisabled");
  }
  if (getRpcError(error)) {
    return describeError(error as FetchBaseQueryError);
  }
  if (
    error instanceof Error &&
    !("status" in (error as unknown as Record<string, unknown>))
  ) {
    return error.message;
  }
  return describeError(error as FetchBaseQueryError | SerializedError);
};
