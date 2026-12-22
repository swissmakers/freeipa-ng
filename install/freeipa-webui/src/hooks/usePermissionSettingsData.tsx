import { useRecordDraft } from "./useRecordDraft";
import { useState, useEffect } from "react";
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useGetPermissionByIdQuery } from "src/services/rpcPermissions";
import { Permission, Metadata } from "src/utils/datatypes/globalDataTypes";

type PermissionSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  originalPermission: Partial<Permission>;
  permission: Partial<Permission>;
  setPermission: (permission: Partial<Permission>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<Permission>;
};

const usePermissionSettings = (cn: string): PermissionSettingsData => {
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};

  const permissionQuery = useGetPermissionByIdQuery(cn, {
    skip: !cn,
  });
  const permissionData = permissionQuery.currentData;

  const [modified, setModified] = useState(false);
  const originalPermission: Partial<Permission> = permissionData?.[0] ?? {};
  const [permission, setPermission, isPermissionLoading] = useRecordDraft<
    Partial<Permission>
  >(permissionQuery, originalPermission);

  const getModifiedValues = (): Partial<Permission> => {
    if (!originalPermission) {
      return {};
    }

    const modifiedValues: Partial<Permission> = {};
    for (const [key, value] of Object.entries(permission)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(originalPermission[key]) !== JSON.stringify(value)) {
          modifiedValues[key] = value;
        }
      } else if (originalPermission[key] !== value) {
        modifiedValues[key] = value;
      }
    }
    return modifiedValues;
  };

  useEffect(() => {
    if (!originalPermission) {
      return;
    }
    let isModified = false;
    for (const [key, value] of Object.entries(permission)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(originalPermission[key]) !== JSON.stringify(value)) {
          isModified = true;
          break;
        }
      } else {
        if (originalPermission[key] !== value) {
          isModified = true;
          break;
        }
      }
    }
    setModified(isModified);
  }, [permission, originalPermission]);

  const onResetValues = () => {
    setPermission({ ...originalPermission });
    setModified(false);
  };

  return {
    isLoading: metadataQuery.isLoading || isPermissionLoading,
    isFetching: permissionQuery.isFetching,
    modified,
    setModified,
    metadata,
    originalPermission,
    permission,
    setPermission,
    refetch: permissionQuery.refetch,
    modifiedValues: getModifiedValues,
    resetValues: onResetValues,
  };
};

export { usePermissionSettings };
