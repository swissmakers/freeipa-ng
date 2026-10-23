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
import CertificateAuthoritySettings from "./CertificateAuthoritySettings";
import CertificateAuthorityCertificate from "./CertificateAuthorityCertificate";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useCaShowQuery } from "src/services/rpcCasProfiles";
import { getRpcError, IPA_ERROR_CODES } from "src/services/rpcErrors";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";

const PATHNAME = "certificate-authorities";

export type CaSection = "settings" | "certificate";

/** Details of a CA (legacy ca details facet), plus its certificate. */
const CertificateAuthorityTabs = ({ section }: { section: CaSection }) => {
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const { t } = useTranslation("cas-profiles");
  const navigate = useNavigate();
  const dispatch = useAppDispatch();

  useUpdateRoute({ pathname: PATHNAME, noBreadcrumb: true });

  const query = useCaShowQuery(cn);
  // data of this CA only (not of the previous one after a rename)
  const data = query.currentData;
  const base = `/${PATHNAME}/${encodeURIComponent(cn)}`;

  const breadcrumbItems: BreadCrumbItem[] = React.useMemo(
    () => [
      { name: t("nav:items.certificate-authorities"), url: `/${PATHNAME}` },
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
    navigate(key === "certificate" ? `${base}/certificate` : base);
  };

  const rpcError = getRpcError(query.error);
  if (rpcError?.code === IPA_ERROR_CODES.NOT_FOUND) {
    return (
      <NotFoundState
        name={cn}
        backTo={`/${PATHNAME}`}
        backLabel={t("ca.details.back")}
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
          id="certificate-authority-title"
          preText={t("ca.details.preTitle")}
          text={cn}
          headingLevel="h1"
        />
      </PageSection>
      {query.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorAlert
            title={t("ca.details.loadFailed")}
            error={query.error}
            dataCy="certificate-authority-error"
            onRetry={() => query.refetch()}
          />
        </PageSection>
      )}
      {!data && query.isFetching && <LoadingState />}
      {data && (
        <PageSection hasBodyWrapper={false} type="tabs" isFilled>
          <Tabs
            activeKey={section}
            onSelect={onSelectTab}
            variant="secondary"
            isBox
            className="pf-v6-u-ml-lg"
            mountOnEnter
            unmountOnExit
            aria-label={t("ca.details.tabsLabel")}
          >
            <Tab
              eventKey="settings"
              data-cy="certificate-authorities-tab-settings"
              title={<TabTitleText>{t("ca.details.tabSettings")}</TabTitleText>}
            >
              <CertificateAuthoritySettings
                ca={data.ca}
                isFetching={query.isFetching}
                onRefresh={() => query.refetch()}
              />
            </Tab>
            <Tab
              eventKey="certificate"
              data-cy="certificate-authorities-tab-certificate"
              title={
                <TabTitleText>{t("ca.details.tabCertificate")}</TabTitleText>
              }
            >
              <CertificateAuthorityCertificate
                ca={data.ca}
                messages={data.messages}
                isFetching={query.isFetching}
                onRefresh={() => query.refetch()}
              />
            </Tab>
          </Tabs>
        </PageSection>
      )}
    </>
  );
};

export default CertificateAuthorityTabs;
