/* eslint-disable @eslint-react/hooks-extra/no-direct-set-state-in-use-effect */
import { useRecordDraft } from "./useRecordDraft";
import React from "react";
// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
// Data types
import { Trust, Metadata } from "src/utils/datatypes/globalDataTypes";
// Utils
import { apiToTrust } from "src/utils/trustsUtils";
import { useTrustShowQuery } from "src/services/rpcTrusts";

type TrustsSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  setModified: (value: boolean) => void;
  resetValues: () => void;
  metadata: Metadata;
  trust: Partial<Trust>;
  originalTrust: Partial<Trust>;
  setTrust: (trust: Partial<Trust>) => void;
  refetch: () => void;
  modifiedValues: () => Partial<Trust>;
};

const useTrustsSettingsData = (trustId: string): TrustsSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] Trust
  const trustDetails = useTrustShowQuery(trustId);
  const trustData = trustDetails.currentData?.result?.result;
  const [modified, setModified] = React.useState(false);
  const trustDuplicate = React.useMemo<Partial<Trust>>(
    () => (trustData ? apiToTrust(trustData) : {}),
    [trustData]
  );
  const [trust, setTrust, isTrustDataLoading] = useRecordDraft(
    trustDetails,
    trustDuplicate
  );

  const settings: TrustsSettingsData = {
    isLoading: metadataLoading || isTrustDataLoading,
    isFetching: trustDetails.isFetching,
    modified,
    setModified,
    metadata,
    resetValues: () => {},
    originalTrust: trustDuplicate,
    trust,
    setTrust,
    refetch: trustDetails.refetch,
    modifiedValues: () => trust,
  };

  const getModifiedValues = (): Partial<Trust> => {
    if (!trustData || !trustDuplicate) {
      return {};
    }

    const modifiedValues = {};
    Object.keys(trust).forEach((key) => {
      if (trustDuplicate[key] !== trust[key]) {
        modifiedValues[key] = trust[key];
      }
    });
    return modifiedValues;
  };

  settings.modifiedValues = getModifiedValues;

  // Detect any change between 'originalTrust' and 'trust' objects
  React.useEffect(() => {
    if (!trustData || !trustDuplicate) {
      return;
    }
    let modified = false;
    for (const [key, value] of Object.entries(trust)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(trustDuplicate[key]) !== JSON.stringify(value)) {
          modified = true;
          break;
        }
      } else if (trustDuplicate[key] !== value) {
        modified = true;
        break;
      }
    }
    setModified(modified);
  }, [trust, trustData, trustDuplicate]);

  const onResetValues = () => {
    setModified(false);
  };
  settings.resetValues = onResetValues;

  return settings;
};

export { useTrustsSettingsData };
