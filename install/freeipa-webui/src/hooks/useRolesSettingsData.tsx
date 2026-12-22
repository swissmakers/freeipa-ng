import { useRecordDraft } from "./useRecordDraft";
import { useState, useEffect } from "react";

// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useRoleShowQuery } from "src/services/rpcRoles";
// Data types
import { Role, Metadata } from "src/utils/datatypes/globalDataTypes";

type RoleSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  originalRole: Partial<Role>;
  role: Partial<Role>;
  setRole: (role: Partial<Role>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<Role>;
};

const useRoleSettings = (roleId: string): RoleSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] Role
  const roleQuery = useRoleShowQuery(roleId);
  const roleData = roleQuery.currentData;
  const [modified, setModified] = useState(false);
  const originalRole: Partial<Role> = roleData?.[0] ?? {};
  const [role, setRole, isRoleLoading] = useRecordDraft<Partial<Role>>(
    roleQuery,
    originalRole
  );

  const getModifiedValues = (): Partial<Role> => {
    if (!originalRole) {
      return {};
    }

    const modifiedValues: Partial<Role> = {};
    for (const [key, value] of Object.entries(role)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(originalRole[key]) !== JSON.stringify(value)) {
          modifiedValues[key] = value;
        }
      } else if (originalRole[key] !== value) {
        modifiedValues[key] = value;
      }
    }
    return modifiedValues;
  };

  useEffect(() => {
    if (!originalRole) {
      return;
    }
    let isModified = false;
    for (const [key, value] of Object.entries(role)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(originalRole[key]) !== JSON.stringify(value)) {
          isModified = true;
          break;
        }
      } else {
        if (originalRole[key] !== value) {
          isModified = true;
          break;
        }
      }
    }
    setModified(isModified);
  }, [role, originalRole]);

  const onResetValues = () => {
    setRole({ ...originalRole });
    setModified(false);
  };

  return {
    isLoading: metadataLoading || isRoleLoading,
    isFetching: roleQuery.isFetching,
    modified,
    setModified,
    metadata,
    originalRole,
    role,
    setRole,
    refetch: roleQuery.refetch,
    modifiedValues: getModifiedValues,
    resetValues: onResetValues,
  };
};

export { useRoleSettings };
