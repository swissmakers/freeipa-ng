import React from "react";
// RPC
import {
  useLazyVaultConfigShowQuery,
  useVaultArchiveInternalMutation,
  useVaultModMutation,
  useVaultRetrieveInternalMutation,
  VaultRef,
} from "src/services/rpcVaults";
// Utils
import { VaultContainer } from "src/utils/vaultUtils";
import { VaultTransferRpc } from "src/utils/vaultTransfer";

/**
 * RPC binding of utils/vaultTransfer for one vault (RTK Query endpoints,
 * errors are thrown as RTK errors). `forVault` binds another vault, e.g.
 * one that was just created.
 */
const useVaultTransfer = (vault?: VaultRef) => {
  const [fetchConfig] = useLazyVaultConfigShowQuery();
  const [archive] = useVaultArchiveInternalMutation();
  const [retrieve] = useVaultRetrieveInternalMutation();
  const [mod] = useVaultModMutation();

  const forVault = React.useCallback(
    (cn: string, container: VaultContainer): VaultTransferRpc => ({
      getConfig: () => fetchConfig().unwrap(),
      archive: (options) => archive({ cn, container, ...options }).unwrap(),
      retrieve: (options) => retrieve({ cn, container, ...options }).unwrap(),
      mod: (fields) => mod({ cn, container, ...fields }).unwrap(),
    }),
    [fetchConfig, archive, retrieve, mod]
  );

  const rpc = React.useMemo(
    () => (vault ? forVault(vault.cn, vault.container) : undefined),
    [forVault, vault?.cn, JSON.stringify(vault?.container)]
  );

  return { rpc, forVault };
};

export default useVaultTransfer;
