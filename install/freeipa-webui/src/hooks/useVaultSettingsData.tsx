import React from "react";
// RPC
import { useVaultShowQuery } from "src/services/rpcVaults";
import { getRpcError } from "src/services/rpcErrors";
// Utils
import { Vault, VaultContainer } from "src/utils/vaultUtils";

/** Editable attributes of a vault (vault_mod_internal). */
export type VaultEditable = Pick<Vault, "description">;

/**
 * Data of a vault details page: the vault (vault_show --all --rights) and
 * the edited copy of its editable attributes.
 */
const useVaultSettings = (cn: string, container: VaultContainer) => {
  const query = useVaultShowQuery({ cn, container });
  // data of the current arguments only (not the previous vault)
  const vault = query.currentData;

  // Edits belong to one server state: a refetch (save, refresh) drops them
  const [edit, setEdit] = React.useState<{
    stamp?: number;
    value: VaultEditable;
  }>();
  const edited: VaultEditable =
    edit && edit.stamp === query.fulfilledTimeStamp
      ? edit.value
      : { description: vault?.description ?? "" };
  const setEdited = (value: VaultEditable) =>
    setEdit({ stamp: query.fulfilledTimeStamp, value });

  const original: VaultEditable = {
    description: vault?.description ?? "",
  };
  const modified =
    vault !== undefined && edited.description !== original.description;

  return {
    vault,
    isLoading: query.isLoading || (query.isFetching && !vault),
    isFetching: query.isFetching,
    error: query.error,
    notFound: query.isError && getRpcError(query.error)?.code === 4001,
    refetch: query.refetch,
    edited,
    setEdited,
    modified,
    revert: () => setEdit(undefined),
  };
};

export { useVaultSettings };
