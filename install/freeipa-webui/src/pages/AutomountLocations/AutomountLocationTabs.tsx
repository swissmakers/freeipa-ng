import React from "react";
// PatternFly
import { PageSection, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import DetailsHeader from "src/components/AutomountSelinux/DetailsHeader";
import {
  ErrorState,
  isNotFoundError,
  LoadingState,
  NotFoundState,
} from "src/components/AutomountSelinux/States";
import AutomountMapsList from "src/pages/AutomountLocations/AutomountMapsList";
import AutomountLocationSettings from "src/pages/AutomountLocations/AutomountLocationSettings";
import AutomountLocationExport from "src/pages/AutomountLocations/AutomountLocationExport";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useContextualHelpTopic from "src/hooks/useContextualHelpTopic";
// RPC
import { useAutomountLocationShowQuery } from "src/services/rpcAutomount";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";
import { locationUrl } from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

type AutomountLocationSection = "maps" | "settings" | "export";

interface PropsToAutomountLocationTabs {
  section: AutomountLocationSection;
}

/**
 * Automount location details (legacy facet groups "automountmap" and
 * "settings"): its maps (default), the identity settings and the file
 * export of `automountlocation_tofiles`.
 */
const AutomountLocationTabs = (props: PropsToAutomountLocationTabs) => {
  const { t } = useTranslation("automount-selinux");
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const navigate = useNavigate();

  useUpdateRoute({ pathname: "automount-locations", noBreadcrumb: true });
  useContextualHelpTopic("automount-locations-settings");

  const locationQuery = useAutomountLocationShowQuery(cn);

  const breadcrumbs = [
    { name: t("automount.locations.title"), url: "/automount-locations" },
    { name: cn, url: locationUrl(cn), isActive: true },
  ];

  if (locationQuery.isLoading) {
    return <LoadingState />;
  }
  if (locationQuery.isError && isNotFoundError(locationQuery.error)) {
    return (
      <NotFoundState
        name={cn}
        backTo="/automount-locations"
        backLabel={t("automount.locations.backToList")}
      />
    );
  }

  const onSelect = (
    _event: React.MouseEvent<HTMLElement, MouseEvent>,
    key: number | string
  ) => {
    const section = key as AutomountLocationSection;
    navigate(locationUrl(cn, section === "maps" ? undefined : section));
  };

  return (
    <>
      <DetailsHeader
        breadcrumbs={breadcrumbs}
        titleId="automount-location-title"
        titlePrefix={t("automount.location.titlePrefix")}
        title={cn}
      />
      {locationQuery.isError && (
        <PageSection hasBodyWrapper={false}>
          <ErrorState
            title={t("automount.location.loadError", { name: cn })}
            error={locationQuery.error}
            dataCy="automount-location-error"
            onRetry={locationQuery.refetch}
          />
        </PageSection>
      )}
      <PageSection hasBodyWrapper={false} type="tabs" isFilled>
        <Tabs
          activeKey={props.section}
          onSelect={onSelect}
          variant="secondary"
          isBox
          className="pf-v6-u-ml-lg"
          mountOnEnter
          unmountOnExit
          aria-label={t("automount.location.tabsLabel")}
        >
          <Tab
            eventKey="maps"
            data-cy="automount-location-tab-maps"
            title={
              <TabTitleText>{t("automount.location.tabs.maps")}</TabTitleText>
            }
          >
            <AutomountMapsList location={cn} />
          </Tab>
          <Tab
            eventKey="settings"
            data-cy="automount-location-tab-settings"
            title={
              <TabTitleText>
                {t("automount.location.tabs.settings")}
              </TabTitleText>
            }
          >
            {locationQuery.data && (
              <AutomountLocationSettings
                location={locationQuery.data}
                isFetching={locationQuery.isFetching}
                onRefresh={locationQuery.refetch}
              />
            )}
          </Tab>
          <Tab
            eventKey="export"
            data-cy="automount-location-tab-export"
            title={
              <TabTitleText>{t("automount.location.tabs.export")}</TabTitleText>
            }
          >
            <AutomountLocationExport location={cn} />
          </Tab>
        </Tabs>
      </PageSection>
    </>
  );
};

export default AutomountLocationTabs;
