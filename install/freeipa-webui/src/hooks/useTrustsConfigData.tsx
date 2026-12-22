import { useRecordDraft } from "./useRecordDraft";
import React from "react";
// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import { useGlobalTrustConfigShowQuery } from "src/services/rpcTrusts";
import { useGroupFindQuery } from "src/services/rpcUserGroups";
// Data types
import {
  GlobalTrustConfig,
  groupType,
  Metadata,
} from "src/utils/datatypes/globalDataTypes";
import { getModifiedValues, isObjectModified } from "src/utils/ipaObjectUtils";
import { apiToGlobalTrustConfig } from "src/utils/trustsConfigUtils";

type TrustsConfigSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  originalGlobalTrustConfig: Partial<GlobalTrustConfig>;
  globalTrustConfig: Partial<GlobalTrustConfig>;
  setGlobalTrustConfig: (cn: Partial<GlobalTrustConfig>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<GlobalTrustConfig>;
  userGroups: groupType[];
};

const useTrustsConfigData = (): TrustsConfigSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] Global trust config
  const globalTrustConfigDetails = useGlobalTrustConfigShowQuery();
  const globalTrustConfigData = globalTrustConfigDetails.currentData;

  // [API call] User groups
  const userGroupsDetails = useGroupFindQuery();
  const userGroupsData = userGroupsDetails.data;

  const [modified, setModified] = React.useState(false);

  const globalTrustConfigDup = React.useMemo<Partial<GlobalTrustConfig>>(() => {
    const record = globalTrustConfigData?.result?.result;
    return record ? apiToGlobalTrustConfig(record) : {};
  }, [globalTrustConfigData]);
  const [
    globalTrustConfig,
    setGlobalTrustConfig,
    isGlobalTrustConfigDataLoading,
  ] = useRecordDraft(globalTrustConfigDetails, globalTrustConfigDup);
  const userGroups = userGroupsData ?? [];

  const settings: TrustsConfigSettingsData = {
    isLoading:
      metadataLoading ||
      isGlobalTrustConfigDataLoading ||
      userGroupsDetails.isLoading,
    isFetching: globalTrustConfigDetails.isFetching,
    modified,
    setModified,
    metadata,
    resetValues: () => {},
    originalGlobalTrustConfig: globalTrustConfigDup,
    globalTrustConfig,
    setGlobalTrustConfig,
    refetch: globalTrustConfigDetails.refetch,
    modifiedValues: () => globalTrustConfig,
    userGroups,
  };

  settings.modifiedValues = (): Partial<GlobalTrustConfig> => {
    return getModifiedValues(globalTrustConfig, globalTrustConfigDup || null);
  };

  React.useEffect(() => {
    const newModified = isObjectModified(
      globalTrustConfig,
      globalTrustConfigDup || null
    );
    if (newModified !== modified) {
      setModified(newModified);
    }
  }, [globalTrustConfig, globalTrustConfigDup]);

  // Reset values
  const onResetValues = () => {
    setModified(false);
  };
  settings.resetValues = onResetValues;

  return settings;
};

export { useTrustsConfigData };
