import { useRecordDraft } from "./useRecordDraft";
import { useState, useEffect } from "react";
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useGetSelfServicePermissionByIdQuery } from "src/services/rpcSelfServicePermissions";
import {
  SelfServicePermission,
  Metadata,
} from "src/utils/datatypes/globalDataTypes";

type SelfServicePermissionSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  originalPermission: Partial<SelfServicePermission>;
  permission: Partial<SelfServicePermission>;
  setPermission: (permission: Partial<SelfServicePermission>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<SelfServicePermission>;
};

const useSelfServicePermissionSettings = (
  aciname: string
): SelfServicePermissionSettingsData => {
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  const permissionQuery = useGetSelfServicePermissionByIdQuery(aciname, {
    skip: !aciname,
  });
  const permissionData = permissionQuery.currentData;

  const [modified, setModified] = useState(false);
  const originalPermission: Partial<SelfServicePermission> =
    permissionData?.[0] ?? {};
  const [permission, setPermission, isPermissionLoading] = useRecordDraft<
    Partial<SelfServicePermission>
  >(permissionQuery, originalPermission);

  const getModifiedValues = (): Partial<SelfServicePermission> => {
    if (!originalPermission) {
      return {};
    }

    const modifiedValues: Partial<SelfServicePermission> = {};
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
    isLoading: metadataLoading || isPermissionLoading,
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

export { useSelfServicePermissionSettings };
