import React from "react";
import { Navigate } from "react-router";
// PatternFly
import {
  EmptyState,
  EmptyStateBody,
  PageSection,
} from "@patternfly/react-core";
// Components
import DataSpinner from "src/components/layouts/DataSpinner";
import TitleLayout from "src/components/layouts/TitleLayout";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppSelector } from "src/store/hooks";
// Utils
import { profilePathOf } from "src/utils/identityUtils";

const AdUserProfile = React.lazy(() => import("./AdUserProfile"));
const PrincipalProfile = React.lazy(() => import("./PrincipalProfile"));

/** Identities without a profile page (unknown whoami object). */
const NoProfile = () => {
  const { t } = useTranslation("self-service");
  useUpdateRoute({ pathname: "profile" });
  return (
    <PageSection hasBodyWrapper={false}>
      <TitleLayout
        id="profile-title"
        headingLevel="h1"
        text={t("profile.title")}
      />
      <EmptyState
        headingLevel="h2"
        titleText={t("profile.title")}
        variant="sm"
        data-cy="profile-not-available"
      >
        <EmptyStateBody>{t("app:profile.notAvailable")}</EmptyStateBody>
      </EmptyState>
    </PageSection>
  );
};

/**
 * "Profile" of the logged-in identity (user menu, landing page of the
 * self-service profiles; legacy `on_profile`: details of the whoami
 * object). IPA users are redirected to their user page; AD users get their
 * ID override in the Default Trust View (the AD self-service menu's only
 * page), hosts and services their own entry.
 */
const ProfilePage = () => {
  const identity = useAppSelector((state) => state.global.identity);
  const target = profilePathOf(identity);

  if (target !== "/profile") {
    return <Navigate to={target} replace />;
  }

  let page: React.ReactNode;
  switch (identity?.kind) {
    case "aduser":
      page = (
        <AdUserProfile
          idView={identity.idView ?? "default trust view"}
          name={identity.pkey}
        />
      );
      break;
    case "host":
    case "service":
      page = <PrincipalProfile object={identity.kind} pkey={identity.pkey} />;
      break;
    default:
      page = <NoProfile />;
  }

  return <React.Suspense fallback={<DataSpinner />}>{page}</React.Suspense>;
};

export default ProfilePage;
