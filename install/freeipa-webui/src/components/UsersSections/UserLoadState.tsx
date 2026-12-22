import React from "react";
import { NotFound } from "src/components/errors/PageErrors";
import DataSpinner from "src/components/layouts/DataSpinner";
import {
  isNotFound,
  LoadError,
} from "src/components/TopologyServers/PageStates";
import type { UserSettingsData } from "src/hooks/useUserSettingsData";
import { i18n } from "src/i18n";

export const getUserLoadState = (data: UserSettingsData) => {
  const { error, isLoading, isFetching, originalUser, refetch } = data;
  if (isLoading || (isFetching && (error || !originalUser.uid))) {
    return <DataSpinner />;
  }
  if (error && !isNotFound(error)) {
    return (
      <LoadError
        title={i18n.t("common:messages.errorOccurred")}
        error={error}
        dataCy="user-load-error"
        onRetry={refetch}
      />
    );
  }
  if (error || !originalUser.uid) return <NotFound />;
  return null;
};
