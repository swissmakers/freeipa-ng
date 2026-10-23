import React from "react";
// PatternFly
import { PageSection, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
// Router
import { useNavigate } from "react-router";
// Layouts
import BreadCrumb, {
  BreadCrumbItem,
} from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
// Components
import {
  ErrorAlert,
  LoadingState,
  NotFoundState,
} from "src/components/CasProfiles/PageStates";
import CertificateProfileSettings from "./CertificateProfileSettings";
import CertificateProfileConfiguration from "./CertificateProfileConfiguration";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCertprofileShowQuery } from "src/services/rpcCasProfiles";
import { getRpcError, IPA_ERROR_CODES } from "src/services/rpcErrors";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";

const PATHNAME = "certificate-profiles";

type CertProfileSection = "settings" | "configuration";

/**
 * Details of a certificate profile (legacy certprofile details facet) and
 * its raw configuration (new: view, edit, upload, download).
 */
const CertificateProfileTabs = ({
  section,
}: {
  section: CertProfileSection;
}) => {
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const { t } = useTranslation("cas-profiles");
  const navigate = useNavigate();
  const dispatch = useAppDispatch();

  useUpdateRoute({ pathname: PATHNAME, noBreadcrumb: true });

  const query = useCertprofileShowQuery(cn);
  const profile = query.currentData;
  const base = `/${PATHNAME}/${encodeURIComponent(cn)}`;

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.certificate-profiles"), url: `/${PATHNAME}` },
      { name: cn, url: base, isActive: true },
    ],
    [cn, t]
  );

  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(breadcrumbItems));
  }, [breadcrumbItems, dispatch]);

  const onSelectTab = (
    _event: React.MouseEvent<HTMLElement, MouseEvent>,
    key: number | string
  ) => {
    navigate(key === "configuration" ? `${base}/configuration` : base);
  };

  if (getRpcError(query.error)?.code === IPA_ERROR_CODES.NOT_FOUND) {
    return (
      <NotFoundState
        name={cn}
        backTo={`/${PATHNAME}`}
        backLabel={t("profile.details.back")}
      />
    );
  }

  return (
    <>
      <PageSection hasBodyWrapper={false}>
        <BreadCrumb
          className="pf-v6-u-mb-sm"
          breadcrumbItems={breadcrumbItems}
        />
        <TitleLayout
          id="certificate-profile-title"
          preText={t("profile.details.preTitle")}
          text={cn}
          headingLevel="h1"
        />
      </PageSection>
      {query.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorAlert
            title={t("profile.details.loadFailed")}
            error={query.error}
            dataCy="certificate-profile-error"
            onRetry={() => query.refetch()}
          />
        </PageSection>
      )}
      {!profile && query.isFetching && <LoadingState />}
      {profile && (
        <PageSection hasBodyWrapper={false} type="tabs" isFilled>
          <Tabs
            activeKey={section}
            onSelect={onSelectTab}
            variant="secondary"
            isBox
            className="pf-v6-u-ml-lg"
            mountOnEnter
            unmountOnExit
            aria-label={t("profile.details.tabsLabel")}
          >
            <Tab
              eventKey="settings"
              data-cy="certificate-profiles-tab-settings"
              title={
                <TabTitleText>{t("profile.details.tabSettings")}</TabTitleText>
              }
            >
              <CertificateProfileSettings
                profile={profile}
                isFetching={query.isFetching}
                onRefresh={() => query.refetch()}
              />
            </Tab>
            <Tab
              eventKey="configuration"
              data-cy="certificate-profiles-tab-configuration"
              title={
                <TabTitleText>
                  {t("profile.details.tabConfiguration")}
                </TabTitleText>
              }
            >
              <CertificateProfileConfiguration profile={profile} />
            </Tab>
          </Tabs>
        </PageSection>
      )}
    </>
  );
};

export default CertificateProfileTabs;
