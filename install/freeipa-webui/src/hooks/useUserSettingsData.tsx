import { useRecordDraft } from "./useRecordDraft";
import type { FetchBaseQueryError } from "@reduxjs/toolkit/query";
import type { SerializedError } from "@reduxjs/toolkit";
import { toIpaRpcQueryError } from "src/services/rpcErrors";

// RPC
import { useGetObjectMetadataQuery } from "src/services/rpc";
import {
  useGetIdpServerQuery,
  useGetRadiusProxyQuery,
} from "src/services/rpcUsers";
import {
  useGetUsersFullQuery,
  useGetActiveUsersQuery,
} from "src/services/rpcUsers";
// Data types
import {
  IDPServer,
  KrbPolicy,
  Metadata,
  PwPolicy,
  RadiusServer,
  User,
} from "src/utils/datatypes/globalDataTypes";
// Utils
import { getModifiedValues, isObjectModified } from "src/utils/ipaObjectUtils";

export type UserSettingsData = {
  error?: FetchBaseQueryError | SerializedError;
  isLoading: boolean;
  isFetching: boolean;
  modified: boolean;
  metadata: Metadata;
  originalUser: Partial<User>;
  user: Partial<User>;
  setUser: (user: Partial<User>) => void;
  pwPolicyData: Partial<PwPolicy>;
  krbtPolicyData: Partial<KrbPolicy>;
  certData?: Record<string, unknown>;
  refetch: () => void;
  modifiedValues: () => Partial<User>;
  radiusServers: RadiusServer[];
  activeUsersList: Partial<User>[];
  idpServers: IDPServer[];
};

const useUserSettings = (
  userId: string,
  selfService = false
): UserSettingsData => {
  return useSettingsData(userId, "active", selfService);
};

const useStageUserSettings = (userId: string): UserSettingsData => {
  return useSettingsData(userId, "stage");
};

const useSettingsData = (
  userId: string,
  userType: "active" | "stage",
  selfService = false
): UserSettingsData => {
  // [API call] Metadata
  const metadataQuery = useGetObjectMetadataQuery();
  const metadata = metadataQuery.data || {};
  const metadataLoading = metadataQuery.isLoading;

  // [API call] User
  const userFullDataQuery = useGetUsersFullQuery(userId, userType);
  const userFullData = userFullDataQuery.currentData;

  // [API call] RADIUS proxy server
  const radiusProxyQuery = useGetRadiusProxyQuery();
  const radiusProxyData = radiusProxyQuery.data;
  const isRadiusProxyLoading = radiusProxyQuery.isLoading;

  // [API call] IdP server
  const idpQuery = useGetIdpServerQuery();
  const idpData = idpQuery.data;
  const isIdpLoading = idpQuery.isLoading;

  // [API call] Active users (uid list)
  const activeUsersListQuery = useGetActiveUsersQuery(undefined, {
    skip: selfService,
  });
  const activeUsersListData = activeUsersListQuery.data;
  const isActiveUsersListLoading = activeUsersListQuery.isLoading;

  const originalUser = userFullData?.user ?? {};
  const [user, setUser, isFullDataLoading] = useRecordDraft<Partial<User>>(
    userFullDataQuery,
    originalUser
  );
  const lookupError = userFullData?.lookupError;

  return {
    error:
      userFullDataQuery.error ??
      (lookupError && toIpaRpcQueryError(lookupError)),
    isLoading:
      metadataLoading ||
      isFullDataLoading ||
      isRadiusProxyLoading ||
      isIdpLoading ||
      isActiveUsersListLoading,
    isFetching: userFullDataQuery.isFetching,
    modified: isObjectModified(user, originalUser),
    metadata,
    originalUser,
    user,
    setUser,
    radiusServers: radiusProxyData || [],
    idpServers: idpData || [],
    activeUsersList: activeUsersListData || [],
    refetch: userFullDataQuery.refetch,
    modifiedValues: () => getModifiedValues(user, originalUser),
    pwPolicyData: userFullData?.pwPolicy ?? {},
    krbtPolicyData: userFullData?.krbtPolicy ?? {},
    certData: userFullData?.cert,
  };
};

export { useUserSettings, useStageUserSettings };
