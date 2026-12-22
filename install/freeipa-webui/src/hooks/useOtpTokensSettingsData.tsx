import { useRecordDraft } from "./useRecordDraft";
import React from "react";
// RPC
import { useGetOtpTokenQuery } from "src/services/rpcOtpTokens";
import { useGetActiveUsersQuery } from "src/services/rpcUsers";
import { useGetObjectMetadataQuery } from "src/services/rpc";
// Data types
import { Metadata, OtpToken, User } from "src/utils/datatypes/globalDataTypes";
import { apiToOtpToken, createEmptyOtpToken } from "src/utils/otpTokensUtils";

type OtpTokensSettingsData = {
  isLoading: boolean;
  isFetching: boolean;
  refetch: () => void;
  modified: boolean;
  setModified: (modified: boolean) => void;
  otpToken: OtpToken;
  users: User[];
  metadata: Metadata;
  originalOtpToken: OtpToken;
  setOtpToken: (otpToken: OtpToken) => void;
  modifiedValues: () => Partial<OtpToken>;
  resetValues: () => void;
};

const useOtpTokensSettingsData = (
  otpTokenId: string
): OtpTokensSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] OTP token
  const otpTokenQuery = useGetOtpTokenQuery(otpTokenId);
  const otpTokenData = otpTokenQuery.currentData;

  // [API call] Active users
  const activeUsersQuery = useGetActiveUsersQuery();
  const activeUsers = activeUsersQuery.data;
  const isActiveUsersLoading = activeUsersQuery.isLoading;

  const [modified, setModified] = React.useState(false);
  const originalOtpToken = React.useMemo(() => {
    const record = otpTokenData?.result?.result;
    return record ? apiToOtpToken(record) : createEmptyOtpToken();
  }, [otpTokenData]);
  const [otpToken, setOtpToken, isOtpTokenLoading] = useRecordDraft(
    otpTokenQuery,
    originalOtpToken
  );
  const users = activeUsers ?? [];

  const settings: OtpTokensSettingsData = {
    isLoading: metadataLoading || isOtpTokenLoading || isActiveUsersLoading,
    isFetching: otpTokenQuery.isFetching || activeUsersQuery.isFetching,
    refetch: () => {
      metadataQuery.refetch();
      otpTokenQuery.refetch();
      activeUsersQuery.refetch();
    },
    modified,
    setModified,
    otpToken,
    users,
    metadata,
    originalOtpToken,
    setOtpToken,
    modifiedValues: () => otpToken,
    resetValues: () => {},
  };

  const getModifiedValues = (): Partial<OtpToken> => {
    const modifiedValues = {};
    Object.keys(otpToken).forEach((key) => {
      if (originalOtpToken[key] !== otpToken[key]) {
        modifiedValues[key] = otpToken[key];
      }
    });
    return modifiedValues;
  };
  settings.modifiedValues = getModifiedValues;

  // Detect any change in 'originalOtpToken' and 'otpToken' objects
  React.useEffect(() => {
    let modified = false;

    for (const [key, value] of Object.entries(otpToken)) {
      if (Array.isArray(value)) {
        if (JSON.stringify(originalOtpToken[key]) !== JSON.stringify(value)) {
          modified = true;
          break;
        }
      } else if (originalOtpToken[key] !== value) {
        modified = true;
        break;
      }
    }
    setModified(modified);
  }, [otpTokenData, otpToken, originalOtpToken]);

  // Reset values
  const onResetValues = () => {
    setModified(false);
  };
  settings.resetValues = onResetValues;

  return settings;
};

export { useOtpTokensSettingsData };
