import React from "react";
// PatternFly
import {
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  PageSection,
} from "@patternfly/react-core";
import { ExclamationCircleIcon } from "@patternfly/react-icons";
// Components
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
// ID override settings of the "idoverrides-radius-idranges" area (built to be
// embedded here with `selfService`)
import IdOverrideSettings from "src/pages/IdOverrides/IdOverrideSettings";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// RPC
import { useIdOverrideUserShowQuery } from "src/services/rpcIdOverrides";
import { describeError } from "src/services/rpcErrors";

interface PropsToAdUserProfile {
  /** ID view of the AD user's override (the Default Trust View). */
  idView: string;
  /** AD user name (user@ad.domain) as reported by whoami. */
  name: string;
}

/**
 * Profile of an AD user (legacy `ad_self_service` menu: the user ID
 * override in the Default Trust View, `idviews.js:475`
 * `aduser_idoverrideuser_pre_op`): titled "Profile", no breadcrumb, no
 * delete action, no link to an IPA user. Fields follow the
 * attributelevelrights of the override (by default AD users may edit their
 * SSH keys, certificates, login shell, GECOS and home directory).
 */
const AdUserProfile = (props: PropsToAdUserProfile) => {
  const { t } = useTranslation("self-service");
  useUpdateRoute({ pathname: "profile" });
  const key = { idView: props.idView, anchor: props.name };
  const query = useIdOverrideUserShowQuery(key);

  let content: React.ReactNode;
  if (query.isLoading) {
    content = <DataSpinner />;
  } else if (query.isError || !query.data) {
    content = (
      <EmptyState
        headingLevel="h2"
        icon={ExclamationCircleIcon}
        status="danger"
        titleText={t("profile.loadFailed")}
        data-cy="profile-load-error"
      >
        <EmptyStateBody>{describeError(query.error)}</EmptyStateBody>
        <EmptyStateFooter>
          <EmptyStateActions>
            <Button
              variant="primary"
              data-cy="profile-button-retry"
              onClick={() => query.refetch()}
            >
              {t("common:actions.retry")}
            </Button>
          </EmptyStateActions>
        </EmptyStateFooter>
      </EmptyState>
    );
  } else {
    content = (
      <IdOverrideSettings
        kind="user"
        idView={props.idView}
        anchor={props.name}
        selfService
      />
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout
          id="profile-title"
          headingLevel="h1"
          preText={t("profile.titlePrefix")}
          text={props.name}
        />
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled data-cy="ad-user-profile">
        {content}
      </PageSection>
    </>
  );
};

export default AdUserProfile;
